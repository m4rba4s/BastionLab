#!/usr/bin/env python3
"""
Zero-Token Live Multi-Region ATS & Job Portal Hunter (SK, CZ, PT, EU & Global Remote).

Discovers real, currently open roles in Systems Security, Rust, Linux Kernel, eBPF,
Reverse Engineering, DevSecOps, Embedded/Firmware, and Infrastructure Security across:
  - Slovakia (SK): Profesia.sk + NoFluffJobs (SK/Remote)
  - Czechia  (CZ): Jobs.cz + NoFluffJobs (CZ/Remote)
  - EU (PT): ITJobs.pt + Landing.jobs JSON API
  - EU/Global ATS: Greenhouse, Ashby & Lever public JSON APIs

Reports live % progress and verifiable proofs to Telegram via AutonomousProgressReporter.
Zero LLM tokens spent!
"""
from __future__ import annotations

import argparse
import concurrent.futures
import html as _html
import json
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SENT_LOG_JSON = WORKSPACE / "income" / "sent_applications.json"
VAULT_JSON = WORKSPACE / "memory" / "browser_staged_tokens.json"
LIVE_JOBS_JSON = WORKSPACE / "income" / "live_ats_jobs.json"
BROWSER_CTL = SCRIPT_DIR / "browser_ctl.py"
HOST_OPS_DIR = WORKSPACE / "skills" / "host-ops" / "scripts"

if str(HOST_OPS_DIR) not in sys.path:
    sys.path.insert(0, str(HOST_OPS_DIR))
try:
    from progress_tracker import AutonomousProgressReporter
except Exception:
    AutonomousProgressReporter = None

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
    "snyk",
    "datadog",
    "consensys",
    "matterlabs",
    "dfinity",
    "aptoslabs",
    "starkware",
    "mozilla",
    "remotecom",
    "checkmarx",
    "feedzai",
    "pipedrive",
    "bolt",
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
    "ebpf": 15,
    "kernel": 14,
    "rust": 14,
    "reverse engineer": 14,
    "vulnerability": 12,
    "exploit": 12,
    "malware": 11,
    "security research": 13,
    "offensive": 11,
    "red team": 11,
    "pentest": 10,
    "systems security": 13,
    "systems engineer": 10,
    "devsecops": 11,
    "appsec": 10,
    "detection": 9,
    "threat": 8,
    "linux": 10,
    "embedded": 10,
    "firmware": 11,
    "c++": 9,
    "golang": 8,
    "security engineer": 10,
    "security architect": 12,
    "security expert": 10,
    "security consultant": 9,
    "security specialist": 9,
    "cybersecurity": 9,
    "kybernet": 9,
    "bezpečnost": 9,
    "segurança": 9,
    "staff security": 10,
    "senior security": 10,
    "protocol security": 10,
    "infrastructure security": 10,
    "network security": 9,
    "cloud security": 8,
    "cryptography": 9,
    "siem": 7,
    "soc ": 6,
    "dfir": 10,
}

EU_GLOBAL_RX = re.compile(
    r"\b(emea|europe|eu\b|eu|remote|lisboa|porto|czech|prague|praha|brno|slovakia|bratislava|košice|"
    r"worldwide|global|anywhere|uk\b|united kingdom|germany|netherlands|spain|poland|switzerland|austria)\b",
    re.IGNORECASE,
)
REMOTE_ALLOW_RX = re.compile(
    r"\b(remote|anywhere|global|worldwide|europe|emea|eu|remote|lisboa|porto|czech|prague|praha|brno|"
    r"slovakia|bratislava|košice|home\s*office|práce z domu|práca z domu|remoto|híbrido|hybrid|distributed)\b",
    re.IGNORECASE,
)
GEO_BLOCK_RX = re.compile(
    r"\b(united states|u\.s\.|us-remote|us only|san francisco|new york|seattle|austin|boston|"
    r"canada|toronto|vancouver|australia|japan|india|singapore|brazil|latam|clearance required|ts/sci)\b",
    re.IGNORECASE,
)
NON_ENG_BLOCK_RX = re.compile(
    r"\b(account executive|sales|recruiter|marketing|legal|counsel|finance|payroll|customer success|"
    r"product manager|project manager|scrum master|business analyst|"
    r"receptionist|bozp|požární|ochranka|strážn|vrátn|úklid|řidič|skladník|elektrikář|fyzická ostraha|"
    r"vigilante|segurança privada|porteiro|graduate|intern\b|internship|junior)\b",
    re.IGNORECASE,
)

_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def _http_get_text(url: str, timeout: int = 9, accept: str = "text/html,application/json") -> str:
    req = urllib.request.Request(url, headers={"User-Agent": _UA, "Accept": accept})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read(2_500_000).decode("utf-8", "ignore")


def _http_json(url: str, timeout: int = 9) -> Any:
    return json.loads(_http_get_text(url, timeout=timeout, accept="application/json"))


def _score_job(title: str, location: str, extra_filter: str = "", region_bonus: int = 0) -> int:
    t_low = f" {title.lower()} "
    loc_low = f" {location.lower()} "
    combined = f"{t_low} {loc_low}"

    if NON_ENG_BLOCK_RX.search(t_low):
        return 0
    has_eu_global = bool(EU_GLOBAL_RX.search(loc_low))
    if GEO_BLOCK_RX.search(loc_low) and not has_eu_global:
        return 0
    if not REMOTE_ALLOW_RX.search(loc_low) and region_bonus <= 0:
        return 0

    score = 0
    for kw, weight in ROLE_KEYWORDS_WEIGHTS.items():
        if kw in t_low:
            score += weight

    if score <= 0:
        return 0

    if extra_filter:
        for tok in extra_filter.lower().split():
            if tok in combined:
                score += 6

    if any(k in loc_low for k in ("eu", "remote", "lisboa", "porto")):
        score += 12
    elif any(k in loc_low for k in ("slovakia", "bratislava", "czech", "prague", "praha", "brno")):
        score += 11
    elif has_eu_global:
        score += 5
    return score + region_bonus


def _fetch_profesia_sk(query: str) -> list[dict[str, Any]]:
    """Slovak portal Profesia.sk IT/Security/Linux/Rust listings."""
    out: list[dict[str, Any]] = []
    queries = [query] if query else ["security", "linux", "devsecops"]
    seen_ids: set[str] = set()
    for q in queries[:3]:
        try:
            url = f"https://www.profesia.sk/praca/informacne-technologie/?search_anywhere={urllib.parse.quote_plus(q)}"
            page = _html.unescape(_http_get_text(url, timeout=10))
            for m in re.finditer(
                r'<h2[^>]*>\s*<a[^>]+href="(/praca/([a-z0-9-]+)/O(\d+)[^"]*)"[^>]*>.*?<span[^>]*class=["\']title["\'][^>]*>(.*?)</span>.*?</a>\s*</h2>(?:\s*<span[^>]*class=["\']employer["\'][^>]*>(.*?)</span>)?',
                page,
                re.S | re.I,
            ):
                _rel, comp_slug, oid, raw_title, raw_emp = m.groups()
                if oid in seen_ids:
                    continue
                title = re.sub(r"<[^>]+>", " ", raw_title or "").strip()
                title = re.sub(r"\s+", " ", title)
                if len(title) < 4 or len(title) > 140:
                    continue
                seen_ids.add(oid)
                clean_url = f"https://www.profesia.sk/praca/{comp_slug}/O{oid}"
                comp = re.sub(r"<[^>]+>", " ", raw_emp or "").strip() or comp_slug.replace("-", " ").title()
                sc = _score_job(title, "Slovakia / Bratislava / Remote", query, region_bonus=4)
                if sc >= 10:
                    out.append({
                        "ats": "profesia_sk",
                        "region": "SK",
                        "company": comp,
                        "title": title,
                        "location": "Slovakia (SK / Remote)",
                        "url": clean_url,
                        "score": sc,
                    })
        except Exception:
            continue
    return out


def _fetch_jobs_cz(query: str) -> list[dict[str, Any]]:
    """Czech portal Jobs.cz IT/Security/Linux/Rust/DevSecOps listings."""
    out: list[dict[str, Any]] = []
    queries = [query] if query else ["security engineer", "linux rust", "devsecops"]
    seen_ids: set[str] = set()
    for q in queries[:3]:
        try:
            url = f"https://www.jobs.cz/prace/?q%5B%5D={urllib.parse.quote_plus(q)}"
            page = _http_get_text(url, timeout=10)
            for m in re.finditer(
                r'href="(https://www\.jobs\.cz/rpd/(\d+)/?[^"]*)"[^>]*>(.*?)</a>',
                page,
                re.S | re.I,
            ):
                full_url, jid, raw_title = m.groups()
                if jid in seen_ids:
                    continue
                title = _html.unescape(re.sub(r"<[^>]+>", " ", raw_title)).strip()
                title = re.sub(r"\s+", " ", title)
                if len(title) < 5 or len(title) > 140:
                    continue
                seen_ids.add(jid)
                clean_url = f"https://www.jobs.cz/rpd/{jid}/"
                sc = _score_job(title, "Czechia / Prague / Remote", query, region_bonus=4)
                if sc >= 10:
                    out.append({
                        "ats": "jobs_cz",
                        "region": "CZ",
                        "company": "Jobs.cz Verified Employer",
                        "title": title,
                        "location": "Czechia (CZ / Remote)",
                        "url": clean_url,
                        "score": sc,
                    })
        except Exception:
            continue
    return out


def _fetch_itjobs_pt(query: str) -> list[dict[str, Any]]:
    """Portuguese IT portal ITJobs.pt listings."""
    out: list[dict[str, Any]] = []
    queries = [query] if query else ["security", "linux", "rust"]
    seen_ids: set[str] = set()
    for q in queries[:3]:
        try:
            url = f"https://www.itjobs.pt/emprego?q={urllib.parse.quote_plus(q)}"
            page = _http_get_text(url, timeout=10)
            for m in re.finditer(
                r'href="(/oferta/(\d+)/[^"]+)"[^>]*>(.*?)</a>',
                page,
                re.S | re.I,
            ):
                rel, oid, raw_title = m.groups()
                if oid in seen_ids:
                    continue
                title = _html.unescape(re.sub(r"<[^>]+>", " ", raw_title)).strip()
                title = re.sub(r"\s+", " ", title)
                if len(title) < 4 or len(title) > 140:
                    continue
                seen_ids.add(oid)
                clean_url = f"https://www.itjobs.pt{rel}"
                sc = _score_job(title, "EU / Remote / Remote", query, region_bonus=5)
                if sc >= 10:
                    out.append({
                        "ats": "itjobs_pt",
                        "region": "PT",
                        "company": "ITJobs.pt Employer",
                        "title": title,
                        "location": "EU (PT / Remote)",
                        "url": clean_url,
                        "score": sc,
                    })
        except Exception:
            continue
    return out


def _fetch_landing_jobs_pt(query: str) -> list[dict[str, Any]]:
    """Portuguese & EU tech portal Landing.jobs public JSON API (includes EUR salary & JD)."""
    out: list[dict[str, Any]] = []
    try:
        items = _http_json("https://landing.jobs/api/v1/jobs?limit=60", timeout=10)
        if not isinstance(items, list):
            return out
        for j in items:
            title = str(j.get("title") or "").strip()
            url = str(j.get("url") or "").strip()
            if not title or not url:
                continue
            locs = j.get("locations") or []
            loc_parts = []
            for lc in locs if isinstance(locs, list) else []:
                if isinstance(lc, dict):
                    loc_parts.append(f"{lc.get('city', '')} {lc.get('country_code', '')}".strip())
            if j.get("remote"):
                loc_parts.append("Remote")
            loc_str = ", ".join(p for p in loc_parts if p) or "EU / EU Remote"
            tags = " ".join(str(t) for t in (j.get("tags") or []))
            sc = _score_job(f"{title} {tags}", loc_str, query, region_bonus=4)
            if sc >= 10:
                sal = ""
                if j.get("gross_salary_low") or j.get("gross_salary_high"):
                    sal = f" ({j.get('gross_salary_low', '?')}–{j.get('gross_salary_high', '?')} {j.get('currency_code', 'EUR')})"
                comp = ""
                m_comp = re.search(r"landing\.jobs/at/([^/]+)/", url)
                if m_comp:
                    comp = m_comp.group(1).replace("-", " ").title()
                out.append({
                    "ats": "landing_jobs_pt",
                    "region": "PT",
                    "company": comp or "Landing.jobs Employer",
                    "title": f"{title}{sal}",
                    "location": loc_str,
                    "url": url,
                    "score": sc,
                })
    except Exception:
        pass
    return out


def _fetch_nofluffjobs(query: str) -> list[dict[str, Any]]:
    """Central Europe NoFluffJobs public JSON API (CZ, SK, PL, HU, EU Remote with salary ranges)."""
    out: list[dict[str, Any]] = []
    try:
        data = _http_json("https://nofluffjobs.com/api/posting", timeout=12)
        posts = data.get("postings") if isinstance(data, dict) else []
        for p in posts or []:
            cat = str(p.get("category") or "").lower()
            if cat not in ("security", "backend", "devops", "embedded", "sysadmin", "ai", "architecture"):
                continue
            regions = [str(r).lower() for r in (p.get("regions") or [])]
            is_remote = bool(p.get("fullyRemote"))
            is_target_reg = any(r in ("cz", "sk", "eu", "pt") for r in regions)
            if not (is_target_reg or is_remote):
                continue
            title = str(p.get("title") or "").strip()
            comp = str(p.get("name") or "NoFluffJobs Employer").strip()
            slug = str(p.get("url") or "").strip()
            if not title or not slug:
                continue
            tech = str(p.get("technology") or "")
            reg_tag = "CZ" if "cz" in regions else ("SK" if "sk" in regions else "EU")
            loc_str = f"{'/'.join(r.upper() for r in regions[:3])} {'Remote' if is_remote else ''}".strip() or "EU Remote"
            sc = _score_job(f"{title} {tech} {cat}", loc_str, query, region_bonus=4 if reg_tag in ("CZ", "SK") else 2)
            if sc >= 11:
                sal = p.get("salary") or {}
                sal_txt = ""
                if isinstance(sal, dict) and sal.get("from"):
                    sal_txt = f" ({sal.get('from')}–{sal.get('to', '?')} {sal.get('currency', 'EUR')})"
                out.append({
                    "ats": "nofluffjobs",
                    "region": reg_tag,
                    "company": comp,
                    "title": f"{title}{sal_txt}",
                    "location": loc_str,
                    "url": f"https://nofluffjobs.com/job/{slug}",
                    "score": sc,
                })
    except Exception:
        pass
    return out


def _fetch_greenhouse(slug: str, query: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        data = _http_json(f"https://boards-api.greenhouse.io/v1/boards/{slug}/jobs", timeout=8)
        for j in data.get("jobs") or []:
            title = str(j.get("title") or "")
            loc = str((j.get("location") or {}).get("name") or "")
            url = str(j.get("absolute_url") or "")
            sc = _score_job(title, loc, query)
            if sc >= 9 and url:
                out.append({
                    "ats": "greenhouse",
                    "region": "EU",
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
        data = _http_json(f"https://api.ashbyhq.com/posting-api/job-board/{slug}", timeout=8)
        for j in data.get("jobs") or []:
            title = str(j.get("title") or "")
            is_rem = bool(j.get("isRemote"))
            loc = str(j.get("location") or "") + (" (Remote)" if is_rem else "")
            url = str(j.get("applyUrl") or j.get("jobUrl") or "")
            sc = _score_job(title, loc, query)
            if sc >= 9 and url:
                out.append({
                    "ats": "ashby",
                    "region": "EU",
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
        data = _http_json(f"https://api.lever.co/v0/postings/{slug}?mode=json", timeout=8)
        if isinstance(data, list):
            for j in data:
                title = str(j.get("text") or "")
                cats = j.get("categories") or {}
                wp = str(j.get("workplaceType") or "")
                loc = f"{cats.get('location', '')} {wp}".strip()
                url = str(j.get("applyUrl") or j.get("hostedUrl") or "")
                sc = _score_job(title, loc, query)
                if sc >= 9 and url:
                    out.append({
                        "ats": "lever",
                        "region": "EU",
                        "company": slug.capitalize(),
                        "title": title,
                        "location": loc,
                        "url": url,
                        "score": sc,
                    })
    except Exception:
        pass
    return out


def _load_dedup_helpers() -> tuple[Any, Any, Any]:
    syn_scripts = WORKSPACE / "skills" / "synapse-insight" / "scripts"
    if syn_scripts.is_dir() and str(syn_scripts) not in sys.path:
        sys.path.insert(0, str(syn_scripts))
    try:
        from dedup_engine import DedupEngine, canonicalize_url, extract_hard_anchor
        return DedupEngine, canonicalize_url, extract_hard_anchor
    except Exception:
        return None, (lambda u: (u or "").rstrip("/").lower()), (lambda *_a, **_kw: "")


def _seen_urls_and_anchors() -> tuple[set[str], set[str]]:
    _, canon_fn, anchor_fn = _load_dedup_helpers()
    seen_urls: set[str] = set()
    seen_anchors: set[str] = set()
    if SENT_LOG_JSON.is_file():
        try:
            for r in json.loads(SENT_LOG_JSON.read_text(encoding="utf-8")):
                if isinstance(r, dict):
                    for k in ("url", "to"):
                        if r.get(k):
                            seen_urls.add(canon_fn(str(r[k])))
                            seen_urls.add(str(r[k]).rstrip("/").lower())
                    anc = anchor_fn("job", url=str(r.get("url") or ""), title=str(r.get("role") or r.get("title") or ""), company=str(r.get("company") or ""))
                    if anc.startswith("job:"):
                        seen_anchors.add(anc)
        except Exception:
            pass
    if VAULT_JSON.is_file():
        try:
            v = json.loads(VAULT_JSON.read_text(encoding="utf-8"))
            for r in v.values():
                if isinstance(r, dict):
                    if r.get("url"):
                        seen_urls.add(canon_fn(str(r["url"])))
                        seen_urls.add(str(r["url"]).rstrip("/").lower())
                    anc = anchor_fn("job", url=str(r.get("url") or ""), title=str(r.get("role") or ""), company=str(r.get("company") or ""))
                    if anc.startswith("job:"):
                        seen_anchors.add(anc)
        except Exception:
            pass
    return seen_urls, seen_anchors


def _seen_urls() -> set[str]:
    urls, _ = _seen_urls_and_anchors()
    return urls


def hunt_live_jobs(
    query: str = "",
    limit: int = 16,
    regions: set[str] | None = None,
) -> list[dict[str, Any]]:
    active_regions = regions or {"sk", "cz", "pt", "eu"}
    if "all" in active_regions:
        active_regions = {"sk", "cz", "pt", "eu"}

    DedupCls, canon_fn, anchor_fn = _load_dedup_helpers()
    seen_urls, seen_anchors = _seen_urls_and_anchors()
    dedup_eng = DedupCls() if DedupCls is not None else None
    found: list[dict[str, Any]] = []
    by_rec_id: dict[int, dict[str, Any]] = {}

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            futs = []
            if "sk" in active_regions:
                futs.append(pool.submit(_fetch_profesia_sk, query))
            if "cz" in active_regions:
                futs.append(pool.submit(_fetch_jobs_cz, query))
            if "pt" in active_regions:
                futs.append(pool.submit(_fetch_itjobs_pt, query))
                futs.append(pool.submit(_fetch_landing_jobs_pt, query))
            if active_regions & {"sk", "cz", "eu"}:
                futs.append(pool.submit(_fetch_nofluffjobs, query))
            if "eu" in active_regions:
                for s in GREENHOUSE_BOARDS:
                    futs.append(pool.submit(_fetch_greenhouse, s, query))
                for s in ASHBY_BOARDS:
                    futs.append(pool.submit(_fetch_ashby, s, query))
                for s in LEVER_BOARDS:
                    futs.append(pool.submit(_fetch_lever, s, query))

            for f in concurrent.futures.as_completed(futs):
                try:
                    for item in f.result():
                        c_url = canon_fn(item["url"])
                        job_anc = anchor_fn("job", url=item["url"], title=item.get("title", ""), company=item.get("company", ""))
                        if c_url in seen_urls or (job_anc.startswith("job:") and job_anc in seen_anchors):
                            continue
                        seen_urls.add(c_url)
                        if job_anc.startswith("job:"):
                            seen_anchors.add(job_anc)

                        # Tier 1 + Tier 2 semantic cross-board merge via DedupEngine
                        if dedup_eng is not None:
                            try:
                                d_res = dedup_eng.ingest(
                                    "job",
                                    title=str(item.get("title") or ""),
                                    text=f"{item.get('company', '')} {item.get('location', '')}",
                                    url=item["url"],
                                    company=str(item.get("company") or ""),
                                    source=str(item.get("ats") or "portal"),
                                    meta={"region": item.get("region"), "score": item.get("score")},
                                )
                                rid = int(d_res.get("record_id") or 0)
                                item["mentions"] = int(d_res.get("mentions") or 1)
                                item["alt_urls"] = d_res.get("urls") or [c_url]
                                if rid and rid in by_rec_id:
                                    # Same job found on multiple boards in this sweep — merge into best copy!
                                    existing = by_rec_id[rid]
                                    existing["mentions"] = max(int(existing.get("mentions") or 1), item["mentions"])
                                    existing["alt_urls"] = item["alt_urls"]
                                    if item["score"] > existing["score"]:
                                        existing["score"] = item["score"]
                                    continue
                                if rid:
                                    by_rec_id[rid] = item
                            except Exception:
                                pass
                        found.append(item)
                except Exception:
                    continue
    finally:
        if dedup_eng is not None:
            dedup_eng.close()

    found.sort(key=lambda x: (x["score"], int(x.get("mentions") or 1)), reverse=True)
    # Balance output across SK / CZ / PT / EU so one board never crowds out regional targets
    top: list[dict[str, Any]] = []
    comp_counts: dict[str, int] = {}
    reg_buckets: dict[str, list[dict[str, Any]]] = {"PT": [], "SK": [], "CZ": [], "EU": []}
    for item in found:
        reg = str(item.get("region") or "EU").upper()
        reg_buckets.setdefault(reg, []).append(item)

    # Round-robin pick from requested regions first to guarantee SK/CZ/PT visibility
    rr_order = ["PT", "SK", "CZ", "EU"]
    added_urls: set[str] = set()
    while len(top) < limit:
        progressed = False
        for reg in rr_order:
            bucket = reg_buckets.get(reg) or []
            while bucket:
                cand = bucket.pop(0)
                u_norm = canon_fn(cand["url"])
                if u_norm in added_urls:
                    continue
                comp = cand["company"]
                if comp_counts.get(comp, 0) >= 2 and comp not in ("Jobs.cz Verified Employer", "ITJobs.pt Employer"):
                    continue
                comp_counts[comp] = comp_counts.get(comp, 0) + 1
                added_urls.add(u_norm)
                top.append(cand)
                progressed = True
                break
            if len(top) >= limit:
                break
        if not progressed:
            break

    LIVE_JOBS_JSON.parent.mkdir(parents=True, exist_ok=True)
    LIVE_JOBS_JSON.write_text(json.dumps(top, ensure_ascii=False, indent=2), encoding="utf-8")
    return top


def main() -> int:
    ap = argparse.ArgumentParser(description="Multi-region SK/CZ/PT/EU ATS & Job Portal Hunter")
    ap.add_argument("query", nargs="*", help="Optional filter keywords")
    ap.add_argument("--regions", default="sk,cz,pt,eu", help="Comma-separated regions: sk,cz,pt,eu,all")
    ap.add_argument("--auto-stage", type=int, default=0, help="Automatically stage top N found jobs in Aegis-Browser")
    ap.add_argument("--limit", type=int, default=16)
    ap.add_argument("--notify-tg", action="store_true", help="Send live % progress & proofs to Telegram")
    ns = ap.parse_args()

    q = " ".join(ns.query).strip()
    regions = {r.strip().lower() for r in ns.regions.split(",") if r.strip()}

    rep = None
    if ns.notify_tg and AutonomousProgressReporter is not None:
        rep = AutonomousProgressReporter(
            f"Охота за вакансиями ({','.join(sorted(regions)).upper()})",
            category="career",
            notify_tg=True,
        ).start("Сканирование SK (Profesia), CZ (Jobs.cz), PT (ITJobs/Landing), EU (NoFluff/ATS)...", percent=15)

    jobs = hunt_live_jobs(query=q, limit=ns.limit, regions=regions)
    if not jobs:
        if rep:
            rep.finish("Новых открытых вакансий по фильтрам не найдено.", ok=True)
        print("⚠️ Подходящих новых открытых вакансий не найдено.")
        return 0

    reg_counts: dict[str, int] = {}
    for j in jobs:
        r = str(j.get("region") or "EU")
        reg_counts[r] = reg_counts.get(r, 0) + 1
    reg_summary = ", ".join(f"{k}:{v}" for k, v in sorted(reg_counts.items()))

    if rep:
        rep.update(
            50 if ns.auto_stage > 0 else 90,
            f"Найдено {len(jobs)} свежих вакансий ({reg_summary})",
            proof_kind="RADAR",
            proof_detail=f"{len(jobs)} live jobs saved to live_ats_jobs.json ({reg_summary})",
            force_tg=True,
        )

    print(f"🎯 **[MULTI-REGION JOB RADAR | НАЙДЕНО {len(jobs)} ОТКРЫТЫХ ВАКАНСИЙ ({reg_summary})]**")
    for idx, j in enumerate(jobs, 1):
        print(
            f"{idx}. **[{j.get('region', 'EU')} | {j['company']}] {j['title']}** (`{j['ats']}`, score=`{j['score']}`)\n"
            f"   📍 `{j['location']}` | 🔗 `{j['url']}`"
        )

    if ns.auto_stage > 0:
        staged_ok = 0
        attempted = 0
        for cand in jobs:
            if staged_ok >= ns.auto_stage or attempted >= max(ns.auto_stage * 3, 4):
                break
            attempted += 1
            pct = min(95, 50 + int(45 * attempted / max(1, ns.auto_stage * 2)))
            if rep:
                rep.update(pct, f"Таргетированный ATS-CV + заполнение: {cand['company']} — {cand['title'][:45]}")
            print(f"\n⚙️ Таргетированный ATS-CV + авто-заполнение в Aegis-Browser: **{cand['company']} — {cand['title']}**...")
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
                timeout=110,
            )
            print(res.stdout.strip())
            if res.returncode == 0 and (
                "APPLICATION STAGED" in res.stdout or "APPLICATION AUTO-SUBMITTED" in res.stdout
            ):
                staged_ok += 1
                if rep:
                    mode_tag = "VERIFIED_SUBMIT" if "VERIFIED" in res.stdout else "STAGED"
                    rep.add_proof(mode_tag, f"[{cand.get('region')}] {cand['company']} — {cand['title'][:50]} ({cand['url'][:70]})")
        if rep:
            rep.finish(
                f"Готово: обработано {attempted}, успешно подготовлено/сдано {staged_ok} (регионы: {reg_summary}).",
                ok=True,
                buttons=[
                    [("✅ Подтвердить анкету", "/browse approve last"), ("📊 Статус браузера", "/browse status")],
                ],
            )
    else:
        if rep:
            rep.finish(
                f"Найдено {len(jobs)} вакансий ({reg_summary}). Выбери действие:",
                ok=True,
                buttons=[
                    [("🚀 Авто-заполнить Топ-2", "/browse hunt --regions sk,cz,pt,eu --auto-stage 2 --notify-tg")],
                ],
            )
        print("\n💡 Подготовить анкету с таргетированным ATS-CV и скриншотом: `/browse stage <url>` или `/browse hunt --regions sk,cz,pt,eu --auto-stage 2 --notify-tg`")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
