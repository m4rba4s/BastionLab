#!/usr/bin/env python3
"""
Zero-Token Live ATS Job Hunter (Greenhouse, Lever & Ashby Public JSON APIs).

Discovers real, currently open Remote/EU/Global roles in Rust, Linux Kernel, eBPF,
Systems Security, Reverse Engineering, and Vulnerability Research directly from
company ATS boards — zero search-engine scraping blocks, zero LLM tokens!
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SENT_LOG_JSON = WORKSPACE / "income" / "sent_applications.json"
VAULT_JSON = WORKSPACE / "memory" / "browser_staged_tokens.json"
LIVE_JOBS_JSON = WORKSPACE / "income" / "live_ats_jobs.json"
BROWSER_CTL = SCRIPT_DIR / "browser_ctl.py"

GREENHOUSE_BOARDS = (
    "cloudflare",
    "tailscale",
    "grafanalabs",
    "chainguard",
    "teleport",
    "fastly",
    "elastic",
    "gitlab",
    "brave",
    "temporaltechnologies",
    "clickhouse",
    "vercel",
    "fireblocks",
    "nethermind",
    "parity",
    "immunefi",
    "halborn",
    "canonical",
    "snyk",
    "datadog",
    "consensys",
    "matterlabs",
    "dfinity",
    "aptoslabs",
    "starkware",
    "mozilla",
)

ASHBY_BOARDS = (
    "supabase",
    "zed",
    "zellic",
    "trailofbits",
    "certora",
    "linear",
    "sentry",
    "posthog",
    "phantom",
    "helius",
)

LEVER_BOARDS = (
    "palantir",
    "swordhealth",
)

ROLE_KEYWORDS_WEIGHTS = {
    "ebpf": 14,
    "kernel": 13,
    "rust": 13,
    "reverse engineer": 13,
    "vulnerability": 11,
    "exploit": 11,
    "malware": 10,
    "security research": 12,
    "offensive": 10,
    "systems security": 12,
    "systems engineer": 10,
    "detection": 8,
    "threat": 7,
    "linux": 9,
    "c++": 8,
    "security engineer": 9,
    "staff security": 9,
    "senior security": 9,
    "protocol security": 9,
    "infrastructure security": 9,
    "cryptography": 8,
}

EU_GLOBAL_RX = re.compile(
    r"\b(emea|europe|eu\b|remote|global|worldwide|global|anywhere|uk\b|united kingdom|germany|netherlands|spain|poland|switzerland)\b",
    re.IGNORECASE,
)
REMOTE_ALLOW_RX = re.compile(
    r"\b(remote|anywhere|global|worldwide|europe|emea|remote|global|distributed)\b",
    re.IGNORECASE,
)
GEO_BLOCK_RX = re.compile(
    r"\b(united states|u\.s\.|us-remote|us only|san francisco|new york|seattle|austin|boston|canada|toronto|vancouver|australia|japan|india|singapore|brazil|latam|clearance required|ts/sci)\b",
    re.IGNORECASE,
)
NON_ENG_BLOCK_RX = re.compile(
    r"\b(account executive|sales|recruiter|marketing|legal|counsel|finance|payroll|customer success|receptionist|governance|compliance analyst)\b",
    re.IGNORECASE,
)


def _http_json(url: str, timeout: int = 7) -> Any:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "ignore"))


def _score_job(title: str, location: str, extra_filter: str = "") -> int:
    t_low = title.lower()
    loc_low = location.lower()
    combined = f"{t_low} {loc_low}"

    if NON_ENG_BLOCK_RX.search(t_low):
        return 0
    has_eu_global = bool(EU_GLOBAL_RX.search(loc_low))
    if GEO_BLOCK_RX.search(loc_low) and not has_eu_global:
        return 0
    if not REMOTE_ALLOW_RX.search(loc_low) and "remote" not in loc_low and "global" not in loc_low:
        return 0

    score = 0
    for kw, weight in ROLE_KEYWORDS_WEIGHTS.items():
        if kw in t_low:
            score += weight

    if extra_filter:
        for tok in extra_filter.lower().split():
            if tok in combined:
                score += 6

    if "remote" in loc_low or "global" in loc_low:
        score += 10
    elif has_eu_global:
        score += 5
    return score


def _fetch_greenhouse(slug: str, query: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = _http_json(f"https://boards-api.greenhouse.io/v1/boards/{slug}/jobs")
        for j in data.get("jobs") or []:
            title = str(j.get("title") or "")
            loc = str((j.get("location") or {}).get("name") or "")
            url = str(j.get("absolute_url") or "")
            sc = _score_job(title, loc, query)
            if sc >= 7 and url:
                out.append({
                    "ats": "greenhouse",
                    "company": slug.capitalize(),
                    "title": title,
                    "location": loc,
                    "url": url,
                    "score": sc,
                })
    except Exception:
        pass
    return out


def _fetch_ashby(slug: str, query: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = _http_json(f"https://api.ashbyhq.com/posting-api/job-board/{slug}")
        for j in data.get("jobs") or []:
            title = str(j.get("title") or "")
            is_rem = bool(j.get("isRemote"))
            loc = str(j.get("location") or "") + (" (Remote)" if is_rem else "")
            url = str(j.get("applyUrl") or j.get("jobUrl") or "")
            sc = _score_job(title, loc, query)
            if sc >= 7 and url:
                out.append({
                    "ats": "ashby",
                    "company": slug.capitalize(),
                    "title": title,
                    "location": loc.strip(),
                    "url": url,
                    "score": sc,
                })
    except Exception:
        pass
    return out


def _fetch_lever(slug: str, query: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = _http_json(f"https://api.lever.co/v0/postings/{slug}?mode=json")
        if isinstance(data, list):
            for j in data:
                title = str(j.get("text") or "")
                cats = j.get("categories") or {}
                wp = str(j.get("workplaceType") or "")
                loc = f"{cats.get('location', '')} {wp}".strip()
                url = str(j.get("applyUrl") or j.get("hostedUrl") or "")
                sc = _score_job(title, loc, query)
                if sc >= 7 and url:
                    out.append({
                        "ats": "lever",
                        "company": slug.capitalize(),
                        "title": title,
                        "location": loc,
                        "url": url,
                        "score": sc,
                    })
    except Exception:
        pass
    return out


def _seen_urls() -> set[str]:
    seen: set[str] = set()
    for p in (SENT_LOG_JSON,):
        if p.is_file():
            try:
                for r in json.loads(p.read_text(encoding="utf-8")):
                    if isinstance(r, dict):
                        for k in ("url", "to"):
                            if r.get(k):
                                seen.add(str(r[k]).rstrip("/").lower())
            except Exception:
                pass
    if VAULT_JSON.is_file():
        try:
            v = json.loads(VAULT_JSON.read_text(encoding="utf-8"))
            for r in v.values():
                if isinstance(r, dict) and r.get("url"):
                    seen.add(str(r["url"]).rstrip("/").lower())
        except Exception:
            pass
    return seen


def hunt_live_jobs(query: str = "", limit: int = 12) -> list[dict[str, Any]]:
    seen = _seen_urls()
    found: list[dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        futs = []
        for s in GREENHOUSE_BOARDS:
            futs.append(pool.submit(_fetch_greenhouse, s, query))
        for s in ASHBY_BOARDS:
            futs.append(pool.submit(_fetch_ashby, s, query))
        for s in LEVER_BOARDS:
            futs.append(pool.submit(_fetch_lever, s, query))

        for f in concurrent.futures.as_completed(futs):
            for item in f.result():
                norm = item["url"].rstrip("/").lower()
                if norm not in seen:
                    seen.add(norm)
                    found.append(item)

    found.sort(key=lambda x: x["score"], reverse=True)
    top: list[dict[str, Any]] = []
    comp_counts: dict[str, int] = {}
    for item in found:
        comp = item["company"]
        if comp_counts.get(comp, 0) >= 2:
            continue
        comp_counts[comp] = comp_counts.get(comp, 0) + 1
        top.append(item)
        if len(top) >= limit:
            break
    LIVE_JOBS_JSON.parent.mkdir(parents=True, exist_ok=True)
    LIVE_JOBS_JSON.write_text(json.dumps(top, ensure_ascii=False, indent=2), encoding="utf-8")
    return top


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("query", nargs="*", help="Optional filter keywords")
    ap.add_argument("--auto-stage", type=int, default=0, help="Automatically stage top N found jobs in Aegis-Browser")
    ap.add_argument("--limit", type=int, default=10)
    ns = ap.parse_args()

    q = " ".join(ns.query).strip()
    jobs = hunt_live_jobs(query=q, limit=ns.limit)
    if not jobs:
        print("⚠️ Подходящих новых открытых remote-вакансий на ATS-досках не найдено.")
        return 0

    print(f"🎯 **[LIVE ATS RADAR | НАЙДЕНО {len(jobs)} ОТКРЫТЫХ REMOTE ВАКАНСИЙ]**")
    for idx, j in enumerate(jobs, 1):
        print(
            f"{idx}. **[{j['company']}] {j['title']}** (`{j['ats']}`, score=`{j['score']}`)\n"
            f"   📍 `{j['location']}` | 🔗 `{j['url']}`"
        )

    if ns.auto_stage > 0:
        staged_ok = 0
        for cand in jobs:
            if staged_ok >= ns.auto_stage:
                break
            print(f"\n⚙️ Авто-заполнение анкеты в Aegis-Browser: **{cand['company']} — {cand['title']}**...")
            res = subprocess.run(
                [
                    "python3",
                    str(BROWSER_CTL),
                    "stage",
                    cand["url"],
                    "--company",
                    cand["company"],
                    "--role",
                    cand["title"],
                ],
                capture_output=True,
                text=True,
                timeout=90,
            )
            print(res.stdout.strip())
            if res.returncode == 0 and (
                "APPLICATION STAGED" in res.stdout or "APPLICATION AUTO-SUBMITTED" in res.stdout
            ):
                staged_ok += 1
    else:
        print("\n💡 Подготовить анкету со скриншотом в Telegram: `/browse stage <url>` или `/browse hunt --auto-stage 1`")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
