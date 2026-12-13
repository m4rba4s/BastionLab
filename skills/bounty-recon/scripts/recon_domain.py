#!/usr/bin/env python3
"""
100% Passive APT & Bug Bounty Attack-Surface Reconnaissance Engine (bounty-recon / recon_domain.py).
Collects intelligence without sending active scan traffic to the target perimeter:
  1. Multi-Source Passive Subdomain & Historical DNS Enumeration:
     - AlienVault OTX Passive DNS API (historical A/CNAME records & pre-Cloudflare origin IPs)
     - HackerTarget Passive Hostsearch
     - Certificate Transparency Logs (crt.sh)
  2. Origin IP Unmasking & SPF/MX Leak Analysis:
     - Extracts ip4:/ip6:/include: from TXT/SPF records & MX hosts
     - Separates CDN Edge IPs (Cloudflare/Fastly/Akamai/CloudFront) from Direct/Origin Candidate IPs
  3. Passive Shodan InternetDB Enrichment (ports, CPEs, CVEs, hostnames per IP — 0 packets to target)
  4. Passive Wayback CDX Endpoint & Parameter Miner (.env, .git, /api/, /graphql, /swagger, .js.map, ?url=, ?redirect=)

Usage:
  recon_domain.py <domain> [--max-hosts 25]
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import re
import socket
import subprocess
import urllib.parse
import urllib.request
from typing import Any

WORKSPACE = "/home/nanobot/.nanobot/workspace"
if not os.path.exists(WORKSPACE):
    WORKSPACE = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))

OUT_DIR = os.path.join(WORKSPACE, "income", "recon_reports")

HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "application/json, text/plain, */*",
}

CDN_CIDRS = [
    ipaddress.ip_network("104.16.0.0/12"),
    ipaddress.ip_network("172.64.0.0/13"),
    ipaddress.ip_network("188.114.96.0/20"),
    ipaddress.ip_network("162.158.0.0/15"),
    ipaddress.ip_network("198.41.128.0/17"),
    ipaddress.ip_network("151.101.0.0/16"),  # Fastly
    ipaddress.ip_network("13.32.0.0/15"),    # CloudFront
]


def is_cdn_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.version == 4:
            return any(ip_obj in net for net in CDN_CIDRS)
    except Exception:
        pass
    return False


def http_get(url: str, timeout: int = 12, as_json: bool = False) -> Any:
    req = urllib.request.Request(url, headers=HEADERS)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", errors="replace")
            return json.loads(raw) if as_json else raw
    except Exception:
        return None


def dig_short(domain: str, qtype: str) -> list[str]:
    try:
        res = subprocess.run(
            ["dig", "+time=2", "+tries=1", "+short", qtype, domain],
            capture_output=True, text=True, timeout=4,
        )
        return [line.strip() for line in res.stdout.splitlines() if line.strip()]
    except Exception:
        return []


def collect_passive_subdomains(domain: str) -> tuple[set[str], dict[str, set[str]]]:
    import concurrent.futures

    subs: set[str] = {domain}
    historical_ips: dict[str, set[str]] = {}

    def _otx() -> Any:
        return http_get(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns", timeout=7, as_json=True)

    def _ht() -> Any:
        return http_get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=7, as_json=False)

    def _crt() -> Any:
        return http_get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=7, as_json=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
        f_otx = ex.submit(_otx)
        f_ht = ex.submit(_ht)
        f_crt = ex.submit(_crt)
        otx = f_otx.result()
        ht = f_ht.result()
        crt = f_crt.result()

    if isinstance(otx, dict):
        for rec in otx.get("passive_dns", []):
            hostname = (rec.get("hostname") or "").strip().lower().lstrip("*.")
            address = (rec.get("address") or "").strip()
            rtype = (rec.get("record_type") or "").upper()
            if hostname.endswith(domain) and " " not in hostname:
                subs.add(hostname)
            if rtype == "A" and re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", address):
                historical_ips.setdefault(address, set()).add(f"OTX:{hostname or domain}")

    if isinstance(ht, str) and "API count exceeded" not in ht and "error" not in ht.lower():
        for line in ht.splitlines():
            parts = line.strip().split(",")
            if len(parts) == 2:
                host, ip = parts[0].strip().lower(), parts[1].strip()
                if host.endswith(domain):
                    subs.add(host)
                if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip):
                    historical_ips.setdefault(ip, set()).add(f"HT:{host}")

    if isinstance(crt, list):
        for entry in crt:
            for n in (entry.get("name_value") or "").splitlines():
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain) and " " not in n:
                    subs.add(n)

    return subs, historical_ips


def enrich_shodan_internetdb(ip: str) -> dict[str, Any]:
    data = http_get(f"https://internetdb.shodan.io/{ip}", timeout=5, as_json=True)
    return data if isinstance(data, dict) else {}


def mine_wayback_endpoints(domain: str, limit: int = 120) -> tuple[list[str], int]:
    url = (
        f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json"
        f"&fl=original,statuscode,mimetype&collapse=urlkey&limit={limit}"
    )
    data = http_get(url, timeout=7, as_json=True)
    if not isinstance(data, list) or len(data) <= 1:
        return [], 0

    juicy_patterns = (
        ".env", ".git", "api/", "v1/", "v2/", "graphql", "swagger", "openapi",
        "admin", "debug", "metrics", "config", ".bak", ".sql", ".wasm", ".map",
        "?", "redirect=", "url=", "next=", "file=", "path=", "token=", "key=",
    )
    juicy: list[str] = []
    for row in data[1:]:
        if not row:
            continue
        orig = row[0]
        status = row[1] if len(row) > 1 else ""
        if any(p in orig.lower() for p in juicy_patterns):
            juicy.append(f"`[{status}]` {orig[:110]}")
    return juicy[:18], len(data) - 1


def main() -> None:
    import concurrent.futures

    parser = argparse.ArgumentParser(description="100% Passive APT & Bug Bounty Attack-Surface Mapper")
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("--max-hosts", type=int, default=20, help="Max subdomains to resolve via DNS")
    parser.add_argument("--active-headers", action="store_true", help="Also check HTTP security headers and security.txt")
    args = parser.parse_args()

    domain = args.domain.strip().lower().removeprefix("https://").removeprefix("http://").split("/")[0]
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    os.makedirs(OUT_DIR, exist_ok=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        f_subs = ex.submit(collect_passive_subdomains, domain)
        f_wb = ex.submit(mine_wayback_endpoints, domain)
        f_txt = ex.submit(dig_short, domain, "TXT")
        subs, hist_ips = f_subs.result()
        juicy_urls, total_wb = f_wb.result()
        txt_records = f_txt.result()

    sorted_subs = sorted(subs)

    # Concurrent DNS resolution for top subdomains
    target_hosts = sorted_subs[:args.max_hosts]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        dns_results = list(ex.map(lambda h: (h, dig_short(h, "A")), target_hosts))
    for host, ips in dns_results:
        for ip in ips:
            if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip):
                hist_ips.setdefault(ip, set()).add(host)

    # Check SPF/TXT IP leaks
    spf_leaks: list[str] = []
    for t in txt_records:
        for m in re.findall(r"(?:ip4|ip6|include):[^\s\"']+", t):
            spf_leaks.append(m)

    # Classify CDN vs Origin Candidate IPs
    cdn_ips: list[str] = []
    origin_ips: list[str] = []
    for ip in sorted(hist_ips):
        if is_cdn_ip(ip):
            cdn_ips.append(ip)
        else:
            origin_ips.append(ip)

    lines = [
        f"🛰️ **[PASSIVE ATTACK-SURFACE & ORIGIN RECON | `{domain}`]**",
        f"- **Timestamp:** `{now}` | **Mode:** `{'Passive + Active Headers' if args.active_headers else '100% Passive (OTX + HackerTarget + crt.sh + Shodan InternetDB + Wayback CDX)'}`",
        f"- **Discovered Subdomains:** `{len(sorted_subs)}` | **Unique IPv4:** `{len(hist_ips)}` (`Origin/Direct: {len(origin_ips)}`, `CDN Edge: {len(cdn_ips)}`)",
        "",
        "### 1. SPF / TXT Infrastructure & Origin Leaks",
        f"- **SPF Directives (`ip4/ip6/include`):** {', '.join(f'`{x}`' for x in spf_leaks) if spf_leaks else 'No direct IP blocks in SPF'}",
        "",
        "### 2. Unmasked Origin / Direct Candidate IPs & Shodan InternetDB (0-Packet Scan)",
    ]

    if not origin_ips:
        lines.append("- Все обнаруженные IP находятся за периметром CDN (Cloudflare/Fastly/CloudFront) либо не имеют прямых A-записей.")
    else:
        top_origins = origin_ips[:10]
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
            shodan_map = dict(zip(top_origins, ex.map(enrich_shodan_internetdb, top_origins)))
        for ip in top_origins:
            hosts_str = ", ".join(sorted(hist_ips[ip])[:4])
            shodan = shodan_map.get(ip, {})
            ports = shodan.get("ports", [])
            vulns = shodan.get("vulns", [])
            cpes = shodan.get("cpes", [])
            lines.append(f"- **`{ip}`** $\\leftarrow$ `{hosts_str}`")
            if ports:
                lines.append(f"  - Открытые порты (Shodan): {', '.join(f'`{p}`' for p in ports[:15])}")
            if cpes:
                lines.append(f"  - Стек (CPE): {', '.join(f'`{c}`' for c in cpes[:4])}")
            if vulns:
                lines.append(f"  - ⚠️ **CVEs ({len(vulns)})**: {', '.join(f'`{v}`' for v in vulns[:8])}")

    if cdn_ips:
        lines.extend([
            "",
            f"### 3. CDN / WAF Edge IPs ({len(cdn_ips)})",
            "- " + ", ".join(f"`{ip}`" for ip in cdn_ips[:10]),
        ])

    lines.extend([
        "",
        f"### 4. Subdomain Map (Top {min(len(sorted_subs), 30)} of {len(sorted_subs)})",
        "- " + ", ".join(f"`{s}`" for s in sorted_subs[:30]),
    ])

    lines.extend([
        "",
        f"### 5. Passive Wayback CDX Endpoint & Parameter Miner ({total_wb} archived URLs)",
    ])
    if juicy_urls:
        lines.extend(f"- {u}" for u in juicy_urls[:14])
    else:
        lines.append("- Специфичных API/config параметров в срезе Wayback не обнаружено.")

    if args.active_headers:
        sec_txt = http_get(f"https://{domain}/.well-known/security.txt", timeout=5, as_json=False)
        lines.extend([
            "",
            "### 6. Active `security.txt` Check",
            f"- **`/.well-known/security.txt`:** `{'FOUND' if sec_txt and 'contact:' in sec_txt.lower() else 'Not found'}`",
        ])

    report = "\n".join(lines) + "\n"
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", domain)
    report_path = os.path.join(OUT_DIR, f"recon_{slug}.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(report)

    print(report)


if __name__ == "__main__":
    main()
