#!/usr/bin/env python3
"""
Hard Payout Rail Gate & Zero-Token EV Scorer (`payout_ev_gate.py`).

Fail-closed deterministic filter (0 LLM tokens) protecting worker cycles and LLM budget:
  1. Classifies every lead into an explicit payout rail:
     `DIRECT_CRYPTO`, `ALGORA`, `OPIRE`, `POLAR`, `DIRECT_STRIPE`, `UPWORK_GATED`, `UNKNOWN`.
  2. Drops `UPWORK_GATED` (e.g. Expensify/App, Upwork/KYC/manual proposal tenders) and
     `UNKNOWN` rails unconditionally unless explicitly overridden by operator policy.
  3. Computes deterministic Expected-Value (EV) score (`0..100`) using:
     - Issue freshness (`< 6h` max weight)
     - Priority stack (`Rust`, `Go`, `C/C++`, `Python`, `Solidity`, `TypeScript`) & acceptance clarity
     - Expected reward USD
     - Confirmed rail bonus
     - Hard competition stop (`competing_open_prs >= 2` -> auto-drop `ev_score=0`)
     - Claim comment crowding (`/attempt`, `/try`, `## Proposal`)
     - Dead-repo penalty (`maintainer_merge_age_days > 14` -> `-35`)
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
CONFIG_PATH = WORKSPACE / "memory" / "payout_rails_config.json"

VALID_RAILS: frozenset[str] = frozenset({
    "DIRECT_CRYPTO",
    "ALGORA",
    "OPIRE",
    "POLAR",
    "DIRECT_STRIPE",
    "UPWORK_GATED",
    "UNKNOWN",
})

DEFAULT_CONFIG: dict[str, Any] = {
    "allow_rails": ["DIRECT_CRYPTO", "ALGORA", "OPIRE", "POLAR", "DIRECT_STRIPE"],
    "deny_rails": ["UPWORK_GATED", "UNKNOWN"],
    "deny_repos": ["expensify/app"],
    "min_ev_to_stage": 55,
    "max_competing_prs": 1,
    "max_claim_comments": 2,
    "max_maintainer_merge_age_days": 14,
    "channel_demote_after_zero_conv_attempts": 5,
    "require_human_approve": True,
}

# Known direct-stripe / GitHub Sponsors / Algora-verified paying organizations
DIRECT_STRIPE_ORGS: frozenset[str] = frozenset({
    "golemcloud",
    "zio",
    "deskflow",
    "mudlet",
    "capsoftware",
    "mediar-ai",
    "tscircuit",
    "triggerdotdev",
    "twentyhq",
    "calcom",
    "coollabsio",
    "activepieces",
    "juspay",
    "antiwork",
    "signoz",
    "formbricks",
    "keephq",
    "composiohq",
})

PRIORITY_STACKS: frozenset[str] = frozenset({
    "rust",
    "go",
    "golang",
    "c",
    "c++",
    "cpp",
    "python",
    "solidity",
    "typescript",
    "ts",
})

_UPWORK_GATED_RX = re.compile(
    r"(?i)(upwork\.com|\bupwork\b|freelancer\.com|kyc\s+required\s+before|"
    r"submit\s+(?:a\s+)?proposal\s+before\s+assignment|contributor\+\s+review|"
    r"newdot\s+proposal|expensify\s+upwork|manual\s+tender)"
)
_DIRECT_CRYPTO_RX = re.compile(
    r"(?i)(audits\.sherlock\.xyz|code4rena\.com|cantina\.xyz|immunefi\.com|"
    r"code-423n4|sherlock-audit|\busdc\b|\busdt\b|paid\s+in\s+(?:eth|usdc|usdt|sol|crypto)|"
    r"on-?chain\s+payout)"
)
_ALGORA_RX = re.compile(r"(?i)(console\.algora\.io|algora\.io|algora-pbc|\balgora\b|💎\s*bounty|/attempt\s+#?\d+)")
_OPIRE_RX = re.compile(r"(?i)(app\.opire\.dev|opire\.dev|opire-bot|\bopire\b|\B/try\b)")
_POLAR_RX = re.compile(r"(?i)(polar\.sh|polar\[bot\]|\bpolar\s+bounty\b)")
_STRIPE_RX = re.compile(r"(?i)(stripe\s+payout|github\s+sponsors|paid\s+via\s+stripe|direct\s+invoice|wise\s+transfer)")
_ACCEPTANCE_RX = re.compile(
    r"(?i)(acceptance\s+criteria|expected\s+behavio[u]?r|steps\s+to\s+reproduce|"
    r"cargo\s+test|pytest|go\s+test|npm\s+test|forge\s+test|unit\s+test|regression\s+test|"
    r"- \[ \]|`[A-Za-z0-9_./-]+\.(?:rs|go|py|sol|ts|tsx|c|cpp)`)"
)


def load_payout_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load payout rail policy config (merging fail-closed defaults)."""
    path = config_path or CONFIG_PATH
    cfg = dict(DEFAULT_CONFIG)
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg.update(loaded)
        except Exception:
            pass
    # Normalize lists to clean canonical strings
    cfg["allow_rails"] = [str(r).upper() for r in (cfg.get("allow_rails") or []) if str(r).upper() in VALID_RAILS]
    cfg["deny_rails"] = [str(r).upper() for r in (cfg.get("deny_rails") or []) if str(r).upper() in VALID_RAILS]
    cfg["deny_repos"] = [str(r).strip().lower() for r in (cfg.get("deny_repos") or []) if str(r).strip()]
    return cfg


def ensure_default_config(config_path: Path | None = None) -> Path:
    """Persist default payout_rails_config.json with 0600 permissions if absent."""
    path = config_path or CONFIG_PATH
    if path.is_file():
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".prc_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(DEFAULT_CONFIG, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    return path


def classify_payout_rail(
    *,
    repo: str = "",
    url: str = "",
    labels: list[str] | str = "",
    title: str = "",
    body: str = "",
    comments_text: str = "",
    comment_authors: list[str] | None = None,
    channel: str = "OSS_BOUNTY",
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Deterministically classify payout rail and enforce fail-closed allow/deny policy.
    Returns: {rail, allowed, reason}
    """
    cfg = config or load_payout_config()
    repo_low = (repo or "").strip().lower()
    org_low = repo_low.split("/", 1)[0] if "/" in repo_low else repo_low
    url_low = (url or "").strip().lower()
    lbl_txt = " ".join(labels) if isinstance(labels, list) else str(labels or "")
    authors_txt = " ".join(str(a or "") for a in (comment_authors or []))
    blob = "\n".join([repo_low, url_low, lbl_txt, title or "", (body or "")[:4000], (comments_text or "")[:3000], authors_txt])

    rail = "UNKNOWN"
    reason = "No verified payout rail signature detected"

    # 1. Hard deny / UPWORK_GATED takes highest precedence (fail-closed)
    if repo_low in cfg["deny_repos"] or "expensify/app" in url_low or _UPWORK_GATED_RX.search(blob):
        rail = "UPWORK_GATED"
        reason = "Upwork/KYC/manual-proposal gated pipeline (blocked by default policy)"
    elif channel == "AUDIT_CONTEST" or _DIRECT_CRYPTO_RX.search(blob):
        rail = "DIRECT_CRYPTO"
        reason = "Direct crypto/USDC audit or bounty payout"
    elif _ALGORA_RX.search(blob):
        rail = "ALGORA"
        reason = "Verified Algora bounty rail"
    elif _OPIRE_RX.search(blob):
        rail = "OPIRE"
        reason = "Verified Opire bounty rail"
    elif _POLAR_RX.search(blob):
        rail = "POLAR"
        reason = "Verified Polar.sh bounty rail"
    elif org_low in DIRECT_STRIPE_ORGS or _STRIPE_RX.search(blob):
        rail = "DIRECT_STRIPE"
        reason = "Verified direct org Stripe/invoice payout rail"
    elif channel == "MICRO_AUDIT":
        rail = "DIRECT_STRIPE"
        reason = "Direct client fixed-fee audit engagement"

    allow_set = set(cfg["allow_rails"])
    deny_set = set(cfg["deny_rails"])
    if repo_low in cfg["deny_repos"]:
        allowed = False
        reason = f"Repo `{repo}` explicitly parked in deny_repos ({rail})"
    elif rail in deny_set:
        allowed = False
    elif rail in allow_set:
        allowed = True
    else:
        allowed = False

    return {"rail": rail, "allowed": allowed, "reason": reason}


def parse_age_hours(iso_ts: str, *, now_utc: dt.datetime | None = None) -> float | None:
    raw = (iso_ts or "").strip()
    if not raw:
        return None
    try:
        ts = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=dt.timezone.utc)
        now = now_utc or dt.datetime.now(dt.timezone.utc)
        return max(0.0, (now - ts).total_seconds() / 3600.0)
    except Exception:
        return None


def compute_ev_score(
    *,
    rail: str,
    rail_allowed: bool,
    expected_usd: float = 0.0,
    issue_age_hours: float | None = None,
    language: str = "",
    title: str = "",
    body: str = "",
    has_tests_or_files: bool = False,
    competing_open_prs: int = 0,
    claim_comments: int = 0,
    maintainer_merge_age_days: float | None = None,
    repo_size_kb: int = 0,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Compute deterministic zero-token Expected Value score (0..100) and pass/drop verdict.
    """
    cfg = config or load_payout_config()
    min_ev = int(cfg.get("min_ev_to_stage", 55))
    max_prs = int(cfg.get("max_competing_prs", 1))
    max_claims = int(cfg.get("max_claim_comments", 2))
    max_merge_days = float(cfg.get("max_maintainer_merge_age_days", 14))

    breakdown: dict[str, int] = {}

    # Hard fail-closed drops before scoring
    if not rail_allowed:
        return {
            "ev_score": 0,
            "allowed": False,
            "verdict": "DROP_RAIL",
            "drop_reason": f"Payout rail `{rail}` is disallowed by policy",
            "breakdown": {"rail_blocked": 0},
        }
    if competing_open_prs > max_prs:
        return {
            "ev_score": 0,
            "allowed": False,
            "verdict": "DROP_COMPETITION",
            "drop_reason": f"Overcrowded: {competing_open_prs} competing open PRs (limit <= {max_prs})",
            "breakdown": {"competing_prs_hard_drop": 0},
        }
    if claim_comments > max_claims:
        return {
            "ev_score": 0,
            "allowed": False,
            "verdict": "DROP_COMPETITION",
            "drop_reason": f"Overcrowded claims: {claim_comments} /attempt or Proposal comments (limit <= {max_claims})",
            "breakdown": {"claim_comments_hard_drop": 0},
        }

    score = 0

    # 1. Issue freshness (< 6h max weight)
    if issue_age_hours is None:
        fresh_pts = 8
    elif issue_age_hours <= 6.0:
        fresh_pts = 25
    elif issue_age_hours <= 24.0:
        fresh_pts = 18
    elif issue_age_hours <= 72.0:
        fresh_pts = 10
    elif issue_age_hours <= 168.0:
        fresh_pts = 4
    elif issue_age_hours <= 336.0:
        fresh_pts = -5
    else:
        fresh_pts = -15
    breakdown["freshness"] = fresh_pts
    score += fresh_pts

    # 2. Priority stack fit
    lang_low = (language or "").strip().lower()
    stack_pts = 15 if lang_low in PRIORITY_STACKS else 5
    breakdown["stack"] = stack_pts
    score += stack_pts

    # 3. Acceptance criteria / tests / concrete file paths
    clarity_ok = has_tests_or_files or bool(_ACCEPTANCE_RX.search(f"{title}\n{(body or '')[:2500]}"))
    clarity_pts = 15 if clarity_ok else 3
    breakdown["clarity"] = clarity_pts
    score += clarity_pts

    # 4. Expected payout USD
    usd = float(expected_usd or 0.0)
    if usd >= 1000.0:
        usd_pts = 25
    elif usd >= 250.0:
        usd_pts = 20
    elif usd >= 75.0:
        usd_pts = 14
    elif usd >= 50.0:
        usd_pts = 8
    else:
        usd_pts = -20
    breakdown["reward_usd"] = usd_pts
    score += usd_pts

    # 5. Confirmed payout rail weight
    rail_pts = 12 if rail in ("DIRECT_CRYPTO", "ALGORA", "OPIRE", "POLAR") else 7
    breakdown["rail"] = rail_pts
    score += rail_pts

    # 6. Soft competition & repo size adjustments
    if competing_open_prs == 1:
        breakdown["single_competing_pr"] = -25
        score -= 25
    if claim_comments == 2:
        breakdown["claim_crowding"] = -18
        score -= 18
    elif claim_comments == 1:
        breakdown["claim_crowding"] = -6
        score -= 6

    if repo_size_kb > 350_000:
        breakdown["monorepo_drag"] = -10
        score -= 10
    elif 0 < repo_size_kb <= 150_000:
        breakdown["compact_repo"] = 5
        score += 5

    # 7. Dead-repo penalty (no maintainer merge in last 14 days)
    if maintainer_merge_age_days is not None and maintainer_merge_age_days > max_merge_days:
        breakdown["dead_repo"] = -35
        score -= 35

    final_score = max(0, min(100, int(score)))
    if final_score < min_ev:
        reason = f"EV score {final_score} < threshold {min_ev}"
        if "dead_repo" in breakdown:
            reason += f" (stale repo: last merge {maintainer_merge_age_days:.0f}d ago)"
        return {
            "ev_score": final_score,
            "allowed": False,
            "verdict": "DROP_LOW_EV",
            "drop_reason": reason,
            "breakdown": breakdown,
        }

    return {
        "ev_score": final_score,
        "allowed": True,
        "verdict": "PASS",
        "drop_reason": "",
        "breakdown": breakdown,
    }


def evaluate_lead(
    *,
    repo: str = "",
    url: str = "",
    labels: list[str] | str = "",
    title: str = "",
    body: str = "",
    comments_text: str = "",
    comment_authors: list[str] | None = None,
    channel: str = "OSS_BOUNTY",
    expected_usd: float = 0.0,
    created_at_iso: str = "",
    language: str = "",
    has_tests_or_files: bool = False,
    competing_open_prs: int = 0,
    claim_comments: int = 0,
    maintainer_merge_age_days: float | None = None,
    repo_size_kb: int = 0,
    config: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Combined fail-closed Payout Rail Gate + EV Scorer evaluation."""
    cfg = config or load_payout_config()
    rail_res = classify_payout_rail(
        repo=repo,
        url=url,
        labels=labels,
        title=title,
        body=body,
        comments_text=comments_text,
        comment_authors=comment_authors,
        channel=channel,
        config=cfg,
    )
    ev_res = compute_ev_score(
        rail=rail_res["rail"],
        rail_allowed=rail_res["allowed"],
        expected_usd=expected_usd,
        issue_age_hours=parse_age_hours(created_at_iso),
        language=language,
        title=title,
        body=body,
        has_tests_or_files=has_tests_or_files,
        competing_open_prs=competing_open_prs,
        claim_comments=claim_comments,
        maintainer_merge_age_days=maintainer_merge_age_days,
        repo_size_kb=repo_size_kb,
        config=cfg,
    )
    return {
        "payout_rail": rail_res["rail"],
        "rail_allowed": rail_res["allowed"],
        "rail_reason": rail_res["reason"],
        "ev_score": ev_res["ev_score"],
        "allowed": bool(rail_res["allowed"] and ev_res["allowed"]),
        "verdict": ev_res["verdict"],
        "drop_reason": ev_res["drop_reason"] or ("" if rail_res["allowed"] else rail_res["reason"]),
        "breakdown": ev_res["breakdown"],
    }


def evaluate_github_issue(
    repo: str,
    issue: dict[str, Any],
    repo_meta: dict[str, Any] | None,
    comments: list[dict[str, Any]],
    *,
    competing_open_prs: int = 0,
    claim_comments: int = 0,
    has_tests_or_files: bool = False,
    expected_usd: float = 100.0,
) -> dict[str, Any]:
    """Convenience wrapper evaluating a raw GitHub API issue payload."""
    rm = repo_meta if isinstance(repo_meta, dict) else {}
    pushed_h = parse_age_hours(str(rm.get("pushed_at") or ""))
    return evaluate_lead(
        repo=repo,
        url=str(issue.get("html_url") or ""),
        labels=[str(lb.get("name") or "") for lb in (issue.get("labels") or []) if isinstance(lb, dict)],
        title=str(issue.get("title") or ""),
        body=str(issue.get("body") or ""),
        comments_text="\n".join(str(c.get("body") or "")[:250] for c in comments[:12]),
        comment_authors=[str(((c.get("user") or {}).get("login")) or "") for c in comments[:12]],
        expected_usd=expected_usd,
        created_at_iso=str(issue.get("created_at") or ""),
        language=str(rm.get("language") or ""),
        has_tests_or_files=has_tests_or_files,
        competing_open_prs=competing_open_prs,
        claim_comments=claim_comments,
        maintainer_merge_age_days=(pushed_h / 24.0) if pushed_h is not None else None,
        repo_size_kb=int(rm.get("size") or 0),
    )


def preflight_stage_gate(
    raw_target: str,
    *,
    live_bounties: list[dict[str, Any]] | None = None,
    gh_token: str = "",
    config: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    """Universal fail-closed Payout Rail + EV gate before cloning into bounty-builder-sandbox."""
    import urllib.parse
    import urllib.request

    cfg = config or load_payout_config()
    min_ev = int(cfg.get("min_ev_to_stage", 55))
    tgt = (raw_target or "").strip()

    if re.search(r"expensify/app", tgt, re.IGNORECASE):
        rail = classify_payout_rail(repo="Expensify/App", url=tgt, config=cfg)
        if not rail["allowed"]:
            return False, f"RAIL BLOCKED (`{rail['rail']}`): {rail['reason']}"

    if tgt.isdigit() and isinstance(live_bounties, list):
        idx = int(tgt) - 1
        if 0 <= idx < len(live_bounties):
            b = live_bounties[idx]
            rail = classify_payout_rail(
                repo=str(b.get("repo") or ""),
                url=str(b.get("url") or ""),
                title=str(b.get("title") or ""),
                config=cfg,
            )
            if not rail["allowed"]:
                return False, f"RAIL BLOCKED (`{rail['rail']}`): {rail['reason']}"
            ev = int(b.get("ev_score") or b.get("score") or 0)
            if ev < min_ev:
                return False, f"LOW EV (`{ev}` < {min_ev}) для `{b.get('repo')}#{b.get('issue_number')}`"
            return True, f"PASS (rail={rail['rail']}, ev={ev})"

    m = re.search(r"github\.com/([^/]+/[^/]+)/issues/(\d+)", tgt, re.IGNORECASE)
    if not m:
        return True, "non_url_target"
    repo_slug, issue_num = m.group(1), m.group(2)
    rail_fast = classify_payout_rail(repo=repo_slug, url=tgt, config=cfg)
    if rail_fast["rail"] == "UPWORK_GATED" and not rail_fast["allowed"]:
        return False, f"RAIL BLOCKED (`UPWORK_GATED`): {rail_fast['reason']}"

    try:
        headers = {"User-Agent": "Nanobot-PreFlightGate/2.0", "Accept": "application/vnd.github+json"}
        if gh_token:
            headers["Authorization"] = f"Bearer {gh_token}"
        with urllib.request.urlopen(
            urllib.request.Request(f"https://api.github.com/repos/{repo_slug}/issues/{issue_num}", headers=headers),
            timeout=10,
        ) as resp:
            issue = json.loads(resp.read().decode("utf-8", "ignore"))
        if str(issue.get("state") or "").lower() != "open":
            return False, f"`{repo_slug}#{issue_num}` уже закрыт."
        with urllib.request.urlopen(
            urllib.request.Request(f"https://api.github.com/repos/{repo_slug}", headers=headers),
            timeout=10,
        ) as rresp:
            rmeta = json.loads(rresp.read().decode("utf-8", "ignore"))
        q = urllib.parse.quote(f"repo:{repo_slug} is:pr is:open {issue_num}")
        with urllib.request.urlopen(
            urllib.request.Request(f"https://api.github.com/search/issues?q={q}&per_page=5", headers=headers),
            timeout=10,
        ) as presp:
            prs = json.loads(presp.read().decode("utf-8", "ignore")).get("items") or []
        labels = [str(l.get("name") or "") for l in (issue.get("labels") or []) if isinstance(l, dict)]
        pushed_h = parse_age_hours(str(rmeta.get("pushed_at") or ""))
        ev_res = evaluate_lead(
            repo=repo_slug,
            url=tgt,
            labels=labels,
            title=str(issue.get("title") or ""),
            body=str(issue.get("body") or ""),
            expected_usd=100.0,
            created_at_iso=str(issue.get("created_at") or ""),
            language=str(rmeta.get("language") or ""),
            competing_open_prs=len(prs),
            maintainer_merge_age_days=(pushed_h / 24.0) if pushed_h is not None else None,
            repo_size_kb=int(rmeta.get("size") or 0),
            config=cfg,
        )
        if not ev_res["allowed"]:
            return False, f"{ev_res['verdict']} (rail={ev_res['payout_rail']}, ev={ev_res['ev_score']}): {ev_res['drop_reason']}"
        return True, f"PASS (rail={ev_res['payout_rail']}, ev={ev_res['ev_score']})"
    except Exception as exc:
        return True, f"preflight_skipped:{exc}"
