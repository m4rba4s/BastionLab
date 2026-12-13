#!/usr/bin/env python3
"""
Big-Money Web3/Systems Audit Contest Radar & CISA KEV Live Threat Feed (`contest_kev_radar.py`).

Zero-token live feeds:
  1. Sherlock Public Audit Contests API (`audits.sherlock.xyz/api/contests`) — real USDC pools ($15k–$1.9M+)
  2. Code4rena (`code-423n4`), Sherlock-Audit & Cantina fresh GitHub audit repositories
  3. CISA Known Exploited Vulnerabilities (`cisa.gov`) — real-time in-the-wild exploited CVEs for Blue/Purple rules
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import time
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"
CACHE_DIR = WORKSPACE / "income" / "purple_intel"

_UA = "Mozilla/5.0 (X11; Linux x86_64) BastionPurpleAPT/1.0"


def _gh_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    if SECRETS_FILE.is_file():
        for line in SECRETS_FILE.read_text(encoding="utf-8").splitlines():
            if line.startswith("GITHUB_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _http_json(url: str, *, gh_auth: bool = False, timeout: int = 10) -> Any:
    headers = {"User-Agent": _UA, "Accept": "application/json"}
    if gh_auth:
        tok = _gh_token()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(4_000_000).decode("utf-8", "ignore"))


def fetch_live_audit_contests(limit: int = 10) -> list[dict[str, Any]]:
    """Fetch active & upcoming high-payout audit contests across Sherlock, Code4rena & Cantina."""
    now_ts = int(time.time())
    contests: list[dict[str, Any]] = []

    # 1. Sherlock Contests JSON API (active + upcoming + ongoing bug bounties)
    try:
        sh = _http_json("https://audits.sherlock.xyz/api/contests", timeout=10)
        items = sh.get("items") if isinstance(sh, dict) else (sh if isinstance(sh, list) else [])
        for it in items or []:
            if not isinstance(it, dict):
                continue
            status = str(it.get("status") or "").upper()
            starts_at = int(it.get("starts_at") or 0)
            ends_at = int(it.get("ends_at") or 0)
            pool = int(it.get("prize_pool") or it.get("rewards") or 0)
            title = str(it.get("title") or "").strip()
            cid = it.get("id")
            type_lbl = str(it.get("type_label") or "Audit Contest")
            if not title or pool < 5000:
                continue
            # Keep RUNNING, CREATED/UPCOMING, or active Public Bug Bounties
            is_live_contest = ends_at > now_ts or status in ("RUNNING", "CREATED", "ACTIVE", "SHERLOCK_JUDGING")
            is_bounty = "bounty" in type_lbl.lower() and pool >= 50000
            if not (is_live_contest or is_bounty):
                continue
            if ends_at > now_ts:
                days_left = round((ends_at - now_ts) / 86400.0, 1)
                state_str = f"🟢 ACTIVE ({days_left}d left)" if starts_at <= now_ts else f"⏳ UPCOMING (starts in {round((starts_at - now_ts)/86400.0, 1)}d)"
            elif is_bounty:
                state_str = "💎 LIVE BUG BOUNTY"
            else:
                continue
            contests.append({
                "platform": "Sherlock",
                "title": title,
                "prize_usd": pool,
                "state": state_str,
                "repo_url": str(it.get("template_repo_name") or ""),
                "url": f"https://audits.sherlock.xyz/contests/{cid}",
            })
    except Exception:
        pass

    # 2. Fresh Code4rena, Sherlock-Audit & Cyfrin GitHub contest repos (active in last 180 days)
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=180)
    for org, platform in (("code-423n4", "Code4rena"), ("sherlock-audit", "Sherlock-GH"), ("Cyfrin", "Cyfrin")):
        try:
            repos = _http_json(
                f"https://api.github.com/orgs/{org}/repos?sort=pushed&direction=desc&per_page=8",
                gh_auth=True,
                timeout=9,
            )
            for r in repos if isinstance(repos, list) else []:
                name = str(r.get("name") or "")
                low_n = name.lower()
                if (
                    not name
                    or name.startswith(".")
                    or low_n.endswith(("-judging", "-findings"))
                    or "findings" in low_n
                    or low_n in ("docs", "audits", "updraft", "foundry-full-course-cu")
                ):
                    continue
                pushed_s = str(r.get("pushed_at") or r.get("created_at") or "")
                try:
                    cdt = dt.datetime.fromisoformat(pushed_s.replace("Z", "+00:00"))
                    if cdt < cutoff:
                        continue
                except Exception:
                    pass
                contests.append({
                    "platform": platform,
                    "title": name,
                    "prize_usd": 0,
                    "state": f"📦 FRESH REPO ({pushed_s[:10]})",
                    "repo_url": str(r.get("clone_url") or ""),
                    "url": str(r.get("html_url") or ""),
                })
        except Exception:
            continue

    # Deduplicate and sort: ACTIVE/UPCOMING timed contests first, then highest USDC pool, then fresh repos
    dedup: list[dict[str, Any]] = []
    seen: set[str] = set()
    for c in contests:
        key = c["url"].lower()
        if key not in seen:
            seen.add(key)
            dedup.append(c)

    def _rank_key(x: dict[str, Any]) -> tuple[int, int, int]:
        st = x["state"]
        tier = 2 if ("ACTIVE" in st or "UPCOMING" in st) else (1 if x["prize_usd"] > 0 else 0)
        return (tier, int(x["prize_usd"]), 1 if "FRESH REPO" in st else 0)

    dedup.sort(key=_rank_key, reverse=True)
    top = dedup[:limit]

    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    (CACHE_DIR / "live_contests.json").write_text(json.dumps(top, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        nb_dir = WORKSPACE / "skills" / "night-bounty" / "scripts"
        if nb_dir.is_dir():
            import sys as _sys
            if str(nb_dir) not in _sys.path:
                _sys.path.insert(0, str(nb_dir))
            from revenue_ledger import RevenueLedger
            with RevenueLedger() as _led:
                for c in top:
                    pool_val = int(c.get("prize_usd") or 0)
                    if pool_val >= 25000 and ("ACTIVE" in str(c.get("state") or "") or "UPCOMING" in str(c.get("state") or "")):
                        slug = c["url"].rstrip("/").split("/")[-1]
                        _led.upsert_lead(
                            lead_id=f"contest:{str(c.get('platform') or 'web3').lower()}:{slug}",
                            channel="AUDIT_CONTEST",
                            payout_rail="DIRECT_CRYPTO",
                            ev_score=85 if pool_val >= 50000 else 72,
                            status="DISCOVERED",
                            title=str(c.get("title") or ""),
                            url=str(c.get("url") or ""),
                            expected_usd=float(pool_val),
                        )
    except Exception:
        pass
    return top


def fetch_cisa_kev(limit: int = 8) -> list[dict[str, Any]]:
    """Fetch latest actively exploited in-the-wild vulnerabilities from CISA KEV."""
    data = _http_json(
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        timeout=12,
    )
    vulns = data.get("vulnerabilities") if isinstance(data, dict) else []
    if not isinstance(vulns, list):
        return []
    vulns_sorted = sorted(vulns, key=lambda v: str(v.get("dateAdded") or ""), reverse=True)
    top: list[dict[str, Any]] = []
    for v in vulns_sorted[:limit]:
        top.append({
            "cve": str(v.get("cveID") or ""),
            "vendor": str(v.get("vendorProject") or ""),
            "product": str(v.get("product") or ""),
            "name": str(v.get("vulnerabilityName") or ""),
            "date_added": str(v.get("dateAdded") or ""),
            "ransomware": str(v.get("knownRansomwareCampaignUse") or "Unknown"),
            "cwes": list(v.get("cwes") or []),
            "summary": str(v.get("shortDescription") or "")[:240],
        })
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    (CACHE_DIR / "latest_kev.json").write_text(json.dumps(top, ensure_ascii=False, indent=2), encoding="utf-8")
    return top


def main() -> int:
    ap = argparse.ArgumentParser(description="Web3/Systems Audit Contests & CISA KEV Radar")
    ap.add_argument("mode", nargs="?", default="contests", choices=["contests", "kev", "all"])
    ap.add_argument("--limit", type=int, default=8)
    ns = ap.parse_args()

    if ns.mode in ("contests", "all"):
        items = fetch_live_audit_contests(limit=ns.limit)
        print(f"💎 **[WEB3 & SYSTEMS AUDIT CONTEST RADAR | {len(items)} TARGETS (USDC/USDT PAYOUTS)]**")
        for idx, c in enumerate(items, 1):
            pool = f"${c['prize_usd']:,} USDC" if c["prize_usd"] else "See repo"
            print(f"{idx}. **{c['state']}** | **[{c['platform']}] {c['title']}** — Pool: **`{pool}`**\n   🔗 `{c['url']}`")
        print("\n💡 Прогнать Red+Blue аудит любого контест-репо в 1 клик: `/purple chain <github_url>`")

    if ns.mode == "all":
        print("\n" + ("─" * 44) + "\n")

    if ns.mode in ("kev", "all"):
        kevs = fetch_cisa_kev(limit=ns.limit)
        print(f"🚨 **[CISA KEV | ТОП-{len(kevs)} УЯЗВИМОСТЕЙ ПОД АКТИВНОЙ ЭКСПЛУАТАЦИЕЙ APT]**")
        for idx, k in enumerate(kevs, 1):
            cwe_txt = ",".join(k["cwes"][:2]) or "N/A"
            print(
                f"{idx}. **`{k['cve']}`** ({k['date_added']}) — **{k['vendor']} {k['product']}** [`{cwe_txt}`]\n"
                f"   📌 {k['name']} (Ransomware: `{k['ransomware']}`)\n"
                f"   🛡️ Сгенерировать Sigma+YARA+Suricata+eBPF детект: `/purple detect {k['cve']}`"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
