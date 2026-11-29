#!/usr/bin/env python3
"""
Subdomain Takeover Checker & Passive Verifier (bounty-recon / takeover_checker.py)
Checks a list of subdomains for dangling CNAME pointers pointing to unclaimed cloud resources
(GitHub Pages, AWS S3, Heroku, Azure, Fastly, Shopify, Vercel, Netlify, WordPress, etc.).

Usage:
  takeover_checker.py <domain_or_list.txt> [--output json|text]
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import urllib.request

FINGERPRINTS = {
    "github.io": {
        "service": "GitHub Pages",
        "nxdomain_or_str": "There isn't a GitHub Pages site here.",
    },
    "herokudns.com": {
        "service": "Heroku",
        "nxdomain_or_str": "No such app",
    },
    "s3.amazonaws.com": {
        "service": "AWS S3",
        "nxdomain_or_str": "NoSuchBucket",
    },
    "azurewebsites.net": {
        "service": "Azure App Service",
        "nxdomain_or_str": "404 Web site not found",
    },
    "shopify.com": {
        "service": "Shopify",
        "nxdomain_or_str": "Sorry, this shop is currently unavailable.",
    },
    "firebaseapp.com": {
        "service": "Firebase",
        "nxdomain_or_str": "Site not found",
    },
    "zendesk.com": {
        "service": "Zendesk",
        "nxdomain_or_str": "Help Center Closed",
    },
    "ghost.io": {
        "service": "Ghost",
        "nxdomain_or_str": "The thing you were looking for is no longer here",
    },
}

def resolve_cname(domain: string) -> tuple[str | None, list[str]]:
    cname = None
    ips = []
    try:
        res = subprocess.run(["dig", "+short", "CNAME", domain], capture_output=True, text=True, timeout=3)
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
        if lines:
            cname = lines[0].rstrip(".")
    except Exception:
        pass

    try:
        res_a = subprocess.run(["dig", "+short", "A", domain], capture_output=True, text=True, timeout=3)
        ips = [l.strip() for l in res_a.stdout.splitlines() if l.strip()]
    except Exception:
        pass

    return cname, ips

def check_takeover(domain: str) -> dict[str, Any]:
    cname, ips = resolve_cname(domain)
    result = {
        "domain": domain,
        "cname": cname,
        "ips": ips,
        "vulnerable": False,
        "service": None,
        "details": "No suspicious CNAME found"
    }

    if not cname:
        # Check if NXDOMAIN
        if not ips:
            result["details"] = "NXDOMAIN / Unresolved domain"
        return result

    matched_service = None
    for target_suffix, fp in FINGERPRINTS.items():
        if target_suffix in cname.lower():
            matched_service = fp["service"]
            target_str = fp["nxdomain_or_str"]
            result["service"] = matched_service
            
            # Fetch HTTP response to verify dangling content
            try:
                req = urllib.request.Request(f"http://{domain}", headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=5) as r:
                    html = r.read().decode("utf-8", errors="replace")
                    if target_str.lower() in html.lower():
                        result["vulnerable"] = True
                        result["details"] = f"Confirmed vulnerable to takeover on {matched_service} (matched string: '{target_str}')"
                    else:
                        result["details"] = f"CNAME points to {matched_service}, but HTTP response does not match error signature."
            except urllib.error.HTTPError as e:
                # 404 / 503 often indicates dangling bucket/app
                try:
                    err_body = e.read().decode("utf-8", errors="replace")
                    if target_str.lower() in err_body.lower() or e.code in [404, 410, 503]:
                        result["vulnerable"] = True
                        result["details"] = f"HTTP {e.code} with signature match or dangling app on {matched_service}"
                    else:
                        result["details"] = f"HTTP {e.code} on {matched_service}"
                except Exception:
                    result["vulnerable"] = True
                    result["details"] = f"HTTP Error {e.code} on {matched_service}"
            except Exception as ex:
                result["vulnerable"] = True
                result["details"] = f"Connection failed / NXDOMAIN on {matched_service}: {ex}"
            break

    if not matched_service:
        result["details"] = f"CNAME points to {cname} (not in standard takeover fingerprint DB)"

    return result

def main() -> None:
    parser = argparse.ArgumentParser(description="Subdomain Takeover Checker")
    parser.add_argument("target", help="Domain or text file containing list of domains")
    args = parser.parse_args()

    domains = []
    if os.path.exists(args.target):
        with open(args.target, "r") as f:
            domains = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    else:
        domains = [args.target]

    print(f"[*] Checking {len(domains)} domain(s) for Subdomain Takeover vectors...")
    for d in domains:
        res = check_takeover(d)
        status = "🔥 [VULNERABLE]" if res["vulnerable"] else "[-] Safe"
        print(f"{status} {res['domain']} -> CNAME: {res['cname']} | {res['details']}")

if __name__ == "__main__":
    main()
