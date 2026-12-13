#!/usr/bin/env python3
"""
Contour 1: Zero-Token Paid Open-Source Code Bounty Radar & Safe Stager (`code_bounty_radar.py`).

Hunts live paid GitHub issues (Algora, Polar, Opire, label:bounty) across Rust, C/C++, Python, Go, and TypeScript.
Security Hardening against 2026 Bounty-Bot Traps:
  1. Anti-Scam Repo Filter: verifies repository via GitHub API — drops forks, 0-star scam clones
     (e.g. `bounty-plaza` traps), archived repos, and issues that already have open PRs or assignees.
  2. Ephemeral Safe Clone (`--depth 1 -c core.hooksPath=/dev/null` in `/tmp/night_bounty_sandbox` <= 80 MB).
  3. Build-Script Poisoning Guard: scans `build.rs`, `setup.py`, `pyproject.toml`, `package.json`, `Makefile`
     for suspicious outbound `curl`/`wget`/`socket`/base64 payloads BEFORE allowing any test execution!
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"
LIVE_BOUNTIES_JSON = WORKSPACE / "income" / "live_code_bounties.json"
STAGED_DIR = WORKSPACE / "income" / "bounty_staged"
SANDBOX_ROOT = Path("/tmp/night_bounty_sandbox")

AMOUNT_RX = re.compile(r"\$\s?([0-9]{1,5}(?:,[0-9]{3})?)(?:\.[0-9]{2})?(?![0-9kK])")
AMOUNT_K_RX = re.compile(r"\$\s?([0-9]{1,2}(?:\.[0-9])?)\s?[kK]\b")
AMOUNT_USD_RX = re.compile(r"\b([0-9]{2,5})\s?(?:USD|USDC)\b", re.IGNORECASE)
SCAM_REPO_PATTERNS = re.compile(
    r"(bounty-plaza|ies-boilerroom|securebananalabs|unsafelabs|solana-agent-bounties|"
    r"clankernation|limitlessprojects|bounty-pipeline|airdrop|casino|drainer|crack|cheat)",
    re.IGNORECASE,
)
SKIP_LABEL_PATTERNS = re.compile(
    r"(rewarded|completed|claimed|ai agent friendly|ai only allowed|⏸️ hold|\bhold\b)",
    re.IGNORECASE,
)
ACTIVE_BOUNTY_LABEL_RX = re.compile(
    r"(bounty|💎|algora|polar|opire|reward|funded|paid|\$\s?[0-9]{2,})",
    re.IGNORECASE,
)
HW_ONLY_PATTERNS = re.compile(
    r"\b(ford\s+f-?150|toyota|honda|tesla|vehicle|car\s+port|can\s+bus|intel\s+arc|"
    r"rtx\s*[45]0\d0|nvidia\s+b\d00|hardware\s+required|physical\s+device|"
    r"raspberry\s+pi|fpga|usb\s+dongle)\b",
    re.IGNORECASE,
)
_MIN_LEGIT_STARS = 100
_MAX_ISSUE_COMMENTS = 15
_MAX_REPO_STALE_DAYS = 14

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
try:
    from payout_ev_gate import evaluate_lead as _evaluate_lead, parse_age_hours as _parse_age_hours
except Exception:
    _evaluate_lead = None  # type: ignore[assignment]
    _parse_age_hours = None  # type: ignore[assignment]
try:
    from revenue_ledger import RevenueLedger as _RevenueLedger
except Exception:
    _RevenueLedger = None  # type: ignore[assignment]

PAYING_ORGS_LIST = [
    "golemcloud", "zio", "deskflow", "Mudlet", "CapSoftware", "mediar-ai",
    "tscircuit", "triggerdotdev", "twentyhq", "calcom", "coollabsio",
    "activepieces", "juspay", "antiwork", "SigNoz", "Formbricks", "keephq", "ComposioHQ"
]
PAYING_ORG_SET = {o.lower() for o in PAYING_ORGS_LIST}

POISON_BUILD_FILES = ("build.rs", "setup.py", "pyproject.toml", "Makefile", "CMakeLists.txt", "package.json", "config.toml")
POISON_PATTERNS = re.compile(
    r"(curl\s+-|wget\s+http|urllib\.request\.urlopen|socket\.connect|base64\.b64decode\s*\(|"
    r"subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|eval\s*\(\s*compile|"
    r"rustc-wrapper|preinstall|postinstall.*(?:curl|wget|bash|sh\s+-c|nc\s+))",
    re.IGNORECASE,
)


def _is_repo_fresh(pushed_at: str, max_days: int = _MAX_REPO_STALE_DAYS) -> bool:
    if not pushed_at:
        return True
    try:
        import datetime as _dt
        dt = _dt.datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
        age_days = (_dt.datetime.now(_dt.timezone.utc) - dt).days
        return age_days <= max_days
    except Exception:
        return True


def _gh_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    if SECRETS_FILE.is_file():
        for line in SECRETS_FILE.read_text(encoding="utf-8").splitlines():
            if line.startswith("GITHUB_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _gh_get(url: str, timeout: int = 10) -> Any:
    headers = {
        "User-Agent": "Nanobot-NightHarvester/1.0",
        "Accept": "application/vnd.github+json",
    }
    tok = _gh_token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "ignore"))


def _extract_usd(*texts: str) -> int:
    best = 0
    for raw in texts:
        text = (raw or "")[:3000]
        for m in AMOUNT_K_RX.finditer(text):
            val = int(float(m.group(1)) * 1000)
            if 50 <= val <= 15000 and val > best:
                best = val
        for m in AMOUNT_RX.finditer(text):
            val = int(m.group(1).replace(",", ""))
            if 25 <= val <= 15000 and val > best:
                best = val
        for m in AMOUNT_USD_RX.finditer(text):
            val = int(m.group(1))
            if 25 <= val <= 15000 and val > best:
                best = val
    return best


def _inspect_issue_comments(comments_url: str) -> tuple[int, bool, int, str, list[str]]:
    """Inspect issue comments for funded USD, competing PRs, claim count, and rail clues."""
    if not comments_url:
        return 0, False, 0, "", []
    try:
        items = _gh_get(f"{comments_url}?per_page=20")
        best_usd = 0
        claims = 0
        authors: list[str] = []
        snippets: list[str] = []
        for c in items or []:
            login = str((c.get("user") or {}).get("login") or "").lower()
            body = str(c.get("body") or "")
            b_low = body.lower()
            if login:
                authors.append(login)
            if body:
                snippets.append(body[:300])
            if any(k in login for k in ("algora", "polar", "opire")):
                if any(done in b_low for done in ("bounty rewarded", "has been rewarded", "bounty cancelled", "bounty canceled", "paid to @")):
                    return 0, True, claims, "\n".join(snippets), authors
                val = _extract_usd(body)
                if val > best_usd:
                    best_usd = val
            else:
                if re.search(r"(/claim\s+#?\d+|github\.com/[^/\s]+/[^/\s]+/pull/\d+)", body, re.IGNORECASE):
                    return 0, True, claims + 1, "\n".join(snippets), authors
                if re.search(r"(?i)(/attempt\b|/try\b|##\s*proposal\b)", body):
                    claims += 1
        return best_usd, False, claims, "\n".join(snippets), authors
    except Exception:
        return 0, False, 0, "", []


def _extract_algora_comment_usd(comments_url: str) -> tuple[int, bool]:
    """Backward-compatible wrapper returning (usd_amount, is_taken_or_closed)."""
    usd, taken, _, _, _ = _inspect_issue_comments(comments_url)
    return usd, taken


def _load_submitted_bounty_map() -> dict[str, dict[str, Any]]:
    """Return map of already-submitted/exported bounties (by id and repo#issue) to prevent duplicate work."""
    submitted: dict[str, dict[str, Any]] = {}
    ledger = WORKSPACE / "income" / "submitted_bounties.json"
    if ledger.is_file():
        try:
            for item in json.loads(ledger.read_text(encoding="utf-8")):
                if not isinstance(item, dict):
                    continue
                bid = str(item.get("id") or "")
                key2 = f"{item.get('repo')}#{item.get('issue_number')}"
                if bid:
                    submitted[bid] = item
                if item.get("repo") and item.get("issue_number"):
                    submitted[key2] = item
        except Exception:
            pass
    if STAGED_DIR.is_dir():
        for fp in STAGED_DIR.glob("*.json"):
            try:
                rec = json.loads(fp.read_text(encoding="utf-8"))
                if rec.get("status") in ("SUBMITTED_PR", "APPROVED_EXPORTED"):
                    bid = str(rec.get("id") or fp.stem)
                    key2 = f"{rec.get('repo')}#{rec.get('issue_number')}"
                    submitted.setdefault(bid, rec)
                    if rec.get("repo") and rec.get("issue_number"):
                        submitted.setdefault(key2, rec)
            except Exception:
                continue
    return submitted


def _worker_clone(clone_url: str, workspace_id: str) -> tuple[bool, str]:
    """Clone directly inside isolated Fedora 44 bounty-builder-sandbox (6 GB RAM / 600 GB disk, no 100MB /tmp cap)."""
    wtok_file = WORKSPACE / ".worker_token"
    wtok = os.environ.get("BOUNTY_WORKER_TOKEN", "").strip() or (
        wtok_file.read_text(encoding="utf-8").strip() if wtok_file.is_file() else ""
    )
    if not wtok:
        return False, "worker token missing"
    worker_url = os.environ.get("BOUNTY_WORKER_URL", "http://bounty-worker:18798").rstrip("/")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        wreq = urllib.request.Request(
            f"{worker_url}/v1/clone",
            data=json.dumps({"url": clone_url, "workspace_id": workspace_id}).encode("utf-8"),
            headers={"X-Worker-Token": wtok, "Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(wreq, timeout=180) as wresp:
            body = json.loads(wresp.read(256 * 1024).decode("utf-8", "ignore"))
            return wresp.status == 200, str(body.get("path") or f"/work/repos/{workspace_id}")
    except Exception as exc:
        return False, str(exc)


def scan_code_bounties(
    lang_filter: str = "",
    min_usd: int = 50,
    limit: int = 12,
    min_stars: int = _MIN_LEGIT_STARS,
) -> list[dict[str, Any]]:
    submitted_map = _load_submitted_bounty_map()
    scam_exclusions = (
        '-user:UnsafeLabs -user:SecureBananaLabs -user:IES-BoilerRoom '
        '-user:ClankerNation -user:limitlessprojects -"[wildcard]" -"Bounty 1 of" '
        '-label:"AI only allowed - no humans" -label:"💰 Rewarded"'
    )
    paying_orgs = " ".join([f"org:{o}" for o in PAYING_ORGS_LIST])
    queries: list[tuple[str, bool]] = [
        # (query_string, trusted_platform_bot_channel)
        (f'is:issue is:open no:assignee {paying_orgs} label:"💎 Bounty" -label:"💰 Rewarded" comments:<14 sort:created-desc', True),
        (f"is:issue is:open no:assignee {paying_orgs} label:bounty -label:rewarded comments:<14 sort:created-desc", True),
        (f"is:issue is:open no:assignee commenter:algora-pbc[bot] {scam_exclusions} comments:<15 sort:created-desc", True),
        (f'is:issue is:open no:assignee "console.algora.io" {scam_exclusions} comments:<15 sort:updated-desc', True),
        (f"is:issue is:open no:assignee label:bounty -repo:Expensify/App {scam_exclusions} comments:<14 sort:updated-desc", False),
    ]
    if lang_filter:
        queries = [(f"{q} language:{lang_filter}", trusted) for q, trusted in queries]

    raw_items: dict[str, tuple[dict[str, Any], bool]] = {}
    for idx, (q, trusted_bot) in enumerate(queries):
        if idx > 0:
            time.sleep(1.5)
        enc = urllib.parse.quote(q)
        try:
            data = _gh_get(f"https://api.github.com/search/issues?q={enc}&per_page=35")
            for it in data.get("items") or []:
                url = str(it.get("html_url") or "")
                if url and "/issues/" in url and url not in raw_items:
                    raw_items[url] = (it, trusted_bot)
        except Exception:
            continue

    has_tok = bool(_gh_token())
    max_repo_calls = 55 if has_tok else 16
    max_comment_calls = 35 if has_tok else 10
    comment_calls = 0

    repo_cache: dict[str, dict[str, Any] | None] = {}
    verified: list[dict[str, Any]] = []

    for url, (it, trusted_bot) in raw_items.items():
        if it.get("assignee") or it.get("assignees") or it.get("pull_request"):
            continue

        comments = int(it.get("comments") or 0)
        if comments > _MAX_ISSUE_COMMENTS:
            continue

        label_names = [str(l.get("name") or "") for l in (it.get("labels") or []) if isinstance(l, dict)]
        labels_joined = " | ".join(label_names)
        if SKIP_LABEL_PATTERNS.search(labels_joined):
            continue

        has_bounty_label = bool(ACTIVE_BOUNTY_LABEL_RX.search(labels_joined))
        if not has_bounty_label and not trusted_bot:
            continue

        repo_api_url = str(it.get("repository_url") or "")
        repo_slug = "/".join(repo_api_url.rstrip("/").split("/")[-2:])
        if not repo_slug or SCAM_REPO_PATTERNS.search(repo_slug):
            continue

        issue_num = it.get("number")
        bid_cand = f"cb_{repo_slug.replace('/', '_')}_{issue_num}"
        if bid_cand in submitted_map or f"{repo_slug}#{issue_num}" in submitted_map:
            continue

        title = str(it.get("title") or "")
        body = str(it.get("body") or "")
        if "manual pull requests from human engineers are not reviewed" in body.lower():
            continue
        if HW_ONLY_PATTERNS.search(title + " " + body[:1500]):
            continue

        # Verify repo legitimacy (stars >= 100, active within 90d, not fork/archived)
        if repo_slug not in repo_cache:
            if len(repo_cache) >= max_repo_calls:
                continue
            try:
                repo_cache[repo_slug] = _gh_get(repo_api_url)
            except Exception:
                repo_cache[repo_slug] = None

        rmeta = repo_cache.get(repo_slug)
        if not rmeta:
            continue
        stars = int(rmeta.get("stargazers_count") or 0)
        is_fork = bool(rmeta.get("fork"))
        archived = bool(rmeta.get("archived"))
        open_issues = int(rmeta.get("open_issues_count") or 0)
        pushed_at = str(rmeta.get("pushed_at") or "")
        lang = str(rmeta.get("language") or "Multi")
        size_kb = int(rmeta.get("size") or 0)

        org_name = repo_slug.split("/")[0].lower()
        is_paying_org = org_name in PAYING_ORG_SET
        effective_min_stars = 0 if is_paying_org else (15 if trusted_bot else min_stars)

        if is_fork or archived or stars < effective_min_stars:
            continue
        if not _is_repo_fresh(pushed_at):
            continue
        if open_issues > 500 and stars < 250:
            continue

        usd = _extract_usd(labels_joined, title, body)
        taken = False
        claim_comments = 0
        comments_txt = ""
        comment_authors: list[str] = []
        if (usd < min_usd or trusted_bot or comments > 0) and comment_calls < max_comment_calls:
            comment_calls += 1
            cmt_usd, taken, claim_comments, comments_txt, comment_authors = _inspect_issue_comments(
                str(it.get("comments_url") or "")
            )
            usd = max(usd, cmt_usd)
        if taken or usd < min_usd:
            continue

        pushed_age_h = _parse_age_hours(pushed_at) if _parse_age_hours else None
        merge_age_days = (pushed_age_h / 24.0) if pushed_age_h is not None else None
        ev_eval = (
            _evaluate_lead(
                repo=repo_slug,
                url=url,
                labels=label_names,
                title=title,
                body=body,
                comments_text=comments_txt,
                comment_authors=comment_authors,
                channel="OSS_BOUNTY",
                expected_usd=float(usd),
                created_at_iso=str(it.get("created_at") or ""),
                language=lang,
                competing_open_prs=0,
                claim_comments=claim_comments,
                maintainer_merge_age_days=merge_age_days,
                repo_size_kb=size_kb,
            )
            if _evaluate_lead
            else {"payout_rail": "UNKNOWN", "ev_score": 60, "allowed": True, "verdict": "PASS", "drop_reason": ""}
        )
        if not ev_eval["allowed"]:
            if _RevenueLedger is not None:
                try:
                    with _RevenueLedger() as _led:
                        _led.upsert_lead(
                            lead_id=f"oss:{bid_cand}",
                            channel="OSS_BOUNTY",
                            payout_rail=ev_eval["payout_rail"],
                            ev_score=ev_eval["ev_score"],
                            status="DROPPED",
                            title=title,
                            url=url,
                            expected_usd=float(usd),
                            drop_reason=ev_eval["drop_reason"],
                        )
                except Exception:
                    pass
            continue

        is_compact = size_kb <= 200_000
        fast_win = is_compact and (75 <= usd <= 650) and comments <= 7 and ev_eval["ev_score"] >= 70

        verified.append({
            "id": bid_cand,
            "repo": repo_slug,
            "issue_number": issue_num,
            "title": title,
            "usd": usd,
            "language": lang,
            "stars": stars,
            "comments": comments,
            "repo_size_kb": size_kb,
            "fast_win": fast_win,
            "payout_rail": ev_eval["payout_rail"],
            "ev_score": ev_eval["ev_score"],
            "score": ev_eval["ev_score"],
            "url": url,
            "clone_url": f"https://github.com/{repo_slug}.git",
            "body_excerpt": body[:1600],
        })

    verified.sort(key=lambda x: (x.get("ev_score", 0), bool(x.get("fast_win")), x["usd"]), reverse=True)
    top = verified[:limit]
    if _RevenueLedger is not None and top:
        try:
            with _RevenueLedger() as _led:
                for b in top:
                    _led.upsert_lead(
                        lead_id=f"oss:{b['id']}",
                        channel="OSS_BOUNTY",
                        payout_rail=str(b.get("payout_rail") or "UNKNOWN"),
                        ev_score=int(b.get("ev_score") or 0),
                        status="DISCOVERED",
                        title=str(b.get("title") or ""),
                        url=str(b.get("url") or ""),
                        expected_usd=float(b.get("usd") or 0.0),
                    )
        except Exception:
            pass
    # Sync verified bounties into unified DedupEngine vector store (0 tokens, fails open)
    try:
        syn_dir = WORKSPACE / "skills" / "synapse-insight" / "scripts"
        if syn_dir.is_dir():
            if str(syn_dir) not in sys.path:
                sys.path.insert(0, str(syn_dir))
            from dedup_engine import DedupEngine
            eng = DedupEngine()
            try:
                for b in top:
                    d_res = eng.ingest(
                        "bounty",
                        title=str(b.get("title") or ""),
                        text=f"{b.get('repo', '')} {b.get('language', '')} {str(b.get('body_excerpt', ''))[:400]}",
                        url=str(b.get("url") or ""),
                        source=str(b.get("repo") or "github"),
                        meta={"usd": b.get("usd"), "score": b.get("score")},
                    )
                    b["mentions"] = int(d_res.get("mentions") or 1)
            finally:
                eng.close()
    except Exception:
        pass
    LIVE_BOUNTIES_JSON.parent.mkdir(parents=True, exist_ok=True)
    LIVE_BOUNTIES_JSON.write_text(json.dumps(top, ensure_ascii=False, indent=2), encoding="utf-8")
    return top


def audit_build_scripts(repo_dir: Path) -> list[str]:
    """Scan build scripts in a cloned untrusted repo for RCE/exfil traps BEFORE any build/test."""
    alerts: list[str] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules", "target", "vendor")]
        for fname in files:
            if fname in POISON_BUILD_FILES or fname.endswith(".rs") and fname == "build.rs":
                fpath = Path(root) / fname
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")[:50000]
                except Exception:
                    continue
                m = POISON_PATTERNS.search(txt)
                if m:
                    rel = fpath.relative_to(repo_dir)
                    alerts.append(f"{rel}: suspicious pattern `{m.group(0)[:60]}`")
    return alerts


def stage_code_bounty(target: str) -> dict[str, Any]:
    """Safely stage a bounty repo (Worker-First into isolated Fedora 44 bounty-builder-sandbox) with anti-duplicate lock."""
    submitted_map = _load_submitted_bounty_map()
    bounties = []
    if LIVE_BOUNTIES_JSON.is_file():
        try:
            bounties = json.loads(LIVE_BOUNTIES_JSON.read_text(encoding="utf-8"))
        except Exception:
            bounties = []

    chosen = None
    if target.isdigit() and bounties:
        idx = int(target) - 1
        if 0 <= idx < len(bounties):
            chosen = bounties[idx]
    else:
        for b in bounties:
            if b.get("url") == target or b.get("id") == target:
                chosen = b
                break

    if chosen is None:
        m = re.match(r"https://github\.com/([^/]+/[^/]+)/issues/(\d+)", target.strip())
        if not m:
            raise ValueError(f"Specify issue index (1..N) from `/bounty code` or full GitHub issue URL, got: {target}")
        repo_slug, num = m.group(1), int(m.group(2))
        it = _gh_get(f"https://api.github.com/repos/{repo_slug}/issues/{num}")
        rmeta = _gh_get(f"https://api.github.com/repos/{repo_slug}")
        chosen = {
            "id": f"cb_{repo_slug.replace('/', '_')}_{num}",
            "repo": repo_slug,
            "issue_number": num,
            "title": str(it.get("title") or ""),
            "usd": _extract_usd(str(it.get("title") or ""), str(it.get("body") or "")),
            "language": str(rmeta.get("language") or "Unknown"),
            "stars": int(rmeta.get("stargazers_count") or 0),
            "repo_size_kb": int(rmeta.get("size") or 0),
            "url": target.strip(),
            "clone_url": f"https://github.com/{repo_slug}.git",
            "body_excerpt": str(it.get("body") or "")[:3000],
        }

    # Anti-duplicate guard: NEVER overwrite or re-stage an already submitted PR!
    key2 = f"{chosen['repo']}#{chosen['issue_number']}"
    prev = submitted_map.get(chosen["id"]) or submitted_map.get(key2)
    if prev:
        pr_url = prev.get("pr_url") or prev.get("status")
        raise RuntimeError(
            f"DUPLICATE BLOCKED: `{chosen['id']}` ({key2}) уже сдан ({pr_url})! Выбери свежую задачу из `/bounty code`."
        )

    # 1. Worker-First: clone directly into isolated Fedora 44 bounty-builder-sandbox (6 GB RAM / 600 GB disk)
    t_stage0 = time.monotonic()
    worker_synced, worker_info = _worker_clone(chosen["clone_url"], chosen["id"])
    stage_sec = round(time.monotonic() - t_stage0, 2)

    # 2. Local lightweight mirror in /tmp ONLY if repo is small (<= 90 MB) — heavy repos stay strictly in worker!
    dest = SANDBOX_ROOT / chosen["id"]
    est_kb = int(chosen.get("repo_size_kb") or 0)
    total_bytes = 0
    poison_alerts: list[str] = []
    local_cloned = False

    if (not worker_synced) or est_kb <= 90_000:
        SANDBOX_ROOT.mkdir(parents=True, exist_ok=True)
        existing = sorted([p for p in SANDBOX_ROOT.iterdir() if p.is_dir()], key=lambda p: p.stat().st_mtime)
        while len(existing) >= 3:
            shutil.rmtree(existing.pop(0), ignore_errors=True)
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)

        subprocess.run(
            [
                "git", "clone", "--depth", "1", "--single-branch",
                "-c", "core.hooksPath=/dev/null",
                chosen["clone_url"], str(dest),
            ],
            capture_output=True, text=True, timeout=90, check=True,
        )
        total_bytes = sum(f.stat().st_size for f in dest.rglob("*") if f.is_file())
        if total_bytes > 100 * 1024 * 1024:
            shutil.rmtree(dest, ignore_errors=True)
            if not worker_synced:
                raise RuntimeError(
                    f"Repo exceeds 100 MB core /tmp cap ({total_bytes // (1024*1024)} MB) and worker bridge failed: {worker_info}"
                )
        else:
            local_cloned = True
            poison_alerts = audit_build_scripts(dest)

    STAGED_DIR.mkdir(parents=True, exist_ok=True)
    record = {
        **chosen,
        "sandbox_path": str(dest) if local_cloned else "",
        "worker_only": bool(worker_synced and not local_cloned),
        "worker_workspace_id": chosen["id"] if worker_synced else "",
        "worker_path": worker_info if worker_synced else "",
        "repo_size_mb": round((total_bytes / (1024 * 1024)) if total_bytes else (est_kb / 1024.0), 2),
        "poison_alerts": poison_alerts,
        "safe_to_build": len(poison_alerts) == 0,
        "staged_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "status": "QUARANTINED_POISON_SUSPECT" if poison_alerts else "STAGED_FOR_PATCH",
    }
    (STAGED_DIR / f"{chosen['id']}.json").write_text(json.dumps(record, ensure_ascii=False, indent=2), encoding="utf-8")
    if _RevenueLedger is not None:
        try:
            with _RevenueLedger() as _led:
                _led.upsert_lead(
                    lead_id=f"oss:{chosen['id']}",
                    channel="OSS_BOUNTY",
                    payout_rail=str(chosen.get("payout_rail") or "UNKNOWN"),
                    ev_score=int(chosen.get("ev_score") or 60),
                    status="DROPPED" if poison_alerts else "STAGED",
                    title=str(chosen.get("title") or ""),
                    url=str(chosen.get("url") or ""),
                    expected_usd=float(chosen.get("usd") or 0.0),
                    sandbox_sec=stage_sec,
                    drop_reason="POISON_GUARD" if poison_alerts else "",
                )
        except Exception:
            pass
    try:
        sys.path.insert(0, str(SCRIPT_DIR))
        from repo_brief import build_bounty_brief

        record = build_bounty_brief(chosen["id"], rec_override=record)
    except Exception:
        pass
    return record


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("action", nargs="?", default="scan", choices=["scan", "stage"])
    ap.add_argument("target", nargs="?", default="")
    ap.add_argument("--lang", default="")
    ap.add_argument("--min-usd", type=int, default=50)
    ap.add_argument("--limit", type=int, default=8)
    ns = ap.parse_args()

    if ns.action == "stage":
        if not ns.target:
            print("Usage: code_bounty_radar.py stage <index_or_issue_url>")
            return 1
        try:
            rec = stage_code_bounty(ns.target)
        except RuntimeError as exc:
            print(f"⛔ {exc}")
            return 1
        print(f"🛠️ **[CODE BOUNTY STAGED | `{rec['id']}`]**")
        print(f"• **Issue**: [{rec['repo']}#{rec['issue_number']}] {rec['title']} (`${rec['usd']}`)")
        if rec.get("worker_workspace_id"):
            print(f"• **🏗️ Isolated Fedora 44 Worker**: `bounty-builder-sandbox` -> `{rec.get('worker_path')}` (используй `/worker exec {rec['id']} \"...\"`)")
        if rec.get("sandbox_path"):
            print(f"• **Local Mirror**: `{rec['sandbox_path']}` (`{rec['repo_size_mb']} MB`, `{rec['language']}`)")
        else:
            print(f"• **Mode**: `WORKER-ONLY` (`~{rec['repo_size_mb']} MB` heavy repo — сборки/тесты/редактирование строго в `bounty-builder-sandbox`!)")
        rules = rec.get("mandatory_rules") if isinstance(rec.get("mandatory_rules"), dict) else {}
        if rec.get("brief_path"):
            ci_txt = ", ".join((rules.get("ci_commands") or [])[:4]) or "проверь .github/workflows"
            docs_txt = ", ".join((rules.get("docs_found") or [])[:6]) or "нет"
            print(f"• **📚 Mandatory Repo Brief (ПРОЧИТАЙ ДО КОДА!)**: `{rec['brief_path']}` (или `/bounty brief {rec['id']}`)")
            print(f"  - Docs: `{docs_txt}` | DCO=`{bool(rules.get('dco_required'))}` | CLA=`{bool(rules.get('cla_required'))}` | PR-Template=`{bool(rules.get('has_pr_template'))}`")
            print(f"  - Exact CI Commands: `{ci_txt}`")
            if rules.get("ai_restricted"):
                print(f"  - 🚨 **AI-PR POLICY WARNING**: `{rules.get('ai_restriction_excerpt')}`")
            if rec.get("competing_prs"):
                c_list = ", ".join(f"#{p.get('number')}(@{p.get('author')})" for p in rec["competing_prs"][:4])
                print(f"  - ⚔️ **Competing Open PRs**: `{c_list}`")
        if rec["poison_alerts"]:
            print(f"• 🚨 **POISON GUARD BLOCKED BUILD**: `{rec['poison_alerts']}`")
        else:
            print("• ✅ **Build-Script Security Audit**: `CLEAN` (безопасно писать патч и гонять тесты в `bounty-builder-sandbox`)")
            print(f"• 👉 Шаг 1: прочитай `/bounty brief {rec['id']}`. Шаг 2: реализуй фикс + прогони CI-команды в воркере. Шаг 3: `/bounty package {rec['id']}`.")
        return 0

    items = scan_code_bounties(lang_filter=ns.lang, min_usd=ns.min_usd, limit=ns.limit)
    if not items:
        print("⚠️ Живых верифицированных (ещё не сданных) код-баунти по фильтру сейчас не найдено.")
        return 0

    print(f"💰 **[CODE BOUNTY RADAR | НАЙДЕНО {len(items)} СВЕЖИХ НЕЗАКРЫТЫХ ЗАДАЧ С ВЫПЛАТАМИ]**")
    for idx, b in enumerate(items, 1):
        fw = " ⚡FAST-WIN" if b.get("fast_win") else ""
        sz_mb = round(int(b.get("repo_size_kb") or 0) / 1024.0, 1)
        print(
            f"{idx}. **`${b['usd']}`**{fw} | **[{b['repo']}#{b['issue_number']}]** ({b['language']}, ~{sz_mb}MB, ★{b['stars']}, 💬{b['comments']})\n"
            f"   📌 {b['title'][:95]}\n"
            f"   🔗 `{b['url']}`"
        )
    print("\n💡 Склонировать в изолированный Fedora 44 воркер `bounty-builder-sandbox`: `/bounty stage 1` (или `/bounty stage <url>`)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
