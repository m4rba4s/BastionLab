#!/usr/bin/env python3
"""
Module 2: Value-First Micro-Audit Lead Engine (`micro_audit_engine.py`).

Autonomous zero-token client discovery + isolated sandbox deep triage + Anti-Slop
outreach dossier generator (Zero-Spam, Human-in-the-Loop):
  1. `discover`: finds active public product/protocol repos (commits <= 7d, 20..3000 stars,
     non-fork, non-archived, excluding tutorials and megacorps with internal AppSec teams).
  2. `triage <owner/repo | local_path>`: clones into isolated `bounty-builder-sandbox`
     (or local safe shallow clone), runs `web3_systems_auditor.py`, strips all low/info noise,
     retains strictly verifiable `CRITICAL`/`HIGH` findings, and computes `evidence_ref`.
  3. `dossier`: renders a concise, zero-slop technical outreach draft (`<= 200` words, `0600`)
     referencing exact `file:line`, remediation/test proof (strictly static on public code),
     and a fixed 3-5 day audit offer — sent to Telegram ONLY on verified high-impact findings
     with `[Approve Draft] / [Drop] / [Snooze]` inline buttons.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"
DRAFTS_DIR = WORKSPACE / "research" / "micro_audit_drafts"
TARGETS_CACHE = WORKSPACE / "income" / "purple_intel" / "micro_audit_targets.json"

for _p in (
    SCRIPT_DIR,
    WORKSPACE / "skills" / "night-bounty" / "scripts",
    WORKSPACE / "skills" / "host-ops" / "scripts",
    WORKSPACE / "skills" / "self-modify" / "scripts",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import web3_systems_auditor as auditor  # noqa: E402

try:
    from blind_critic import refute_scan_report
except Exception:
    refute_scan_report = None  # type: ignore[assignment]

try:
    from revenue_ledger import RevenueLedger
except Exception:
    RevenueLedger = None  # type: ignore[assignment]

try:
    from send_tg_file import send_telegram_text
except Exception:
    send_telegram_text = None  # type: ignore[assignment]

_UA = "BastionLab-MicroAudit/1.0"
_SAFE_GH_URL_RX = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$")
_SAFE_OWNER_REPO_RX = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")
_SAFE_DRAFT_ID_RX = re.compile(r"^[A-Za-z0-9._-]{4,80}$")

# Exclude mega-orgs that already have large internal security teams
_LARGE_SEC_TEAM_ORGS: frozenset[str] = frozenset({
    "google", "googleapis", "microsoft", "azure", "facebook", "meta", "meta-llama",
    "amazon", "aws", "apple", "cloudflare", "openai", "anthropic", "anthropics",
    "ethereum", "solana-labs", "rust-lang", "golang", "kubernetes", "paritytech",
    "coinbase", "binance", "trailofbits", "openzeppelin", "hashicorp", "datadog",
    "stripe", "netflix", "uber", "airbnb", "shopify", "vercel", "supabase", "docker",
})

_TUTORIAL_NOISE_RX = re.compile(
    r"(?i)(awesome-|tutorial|course|homework|bootcamp|leetcode|cheatsheet|boilerplate|"
    r"starter[-_ ]kit|workshop|examples?-only|learning[-_ ]|study[-_ ]notes|interview[-_ ]prep|ctf[-_ ])"
)

_HIGH_VALUE_DOMAIN_RX = re.compile(
    r"(?i)(vault|defi|bridge|swap|dex|wallet|staking|lending|zk|rollup|indexer|rpc|"
    r"auth|oauth|jwt|kms|proxy|gateway|agent|mcp|sandbox|payments?|billing|ledger|trading|crypto|solana|anchor|evm|solidity)"
)

_HIGH_IMPACT_RULES: frozenset[str] = frozenset({
    "SOL_REENTRANCY_CALL_VALUE",
    "SOL_DELEGATECALL_UNTRUSTED",
    "SOL_TX_ORIGIN_AUTH",
    "SOL_UNISWAP_SPOT_SLOT0_ORACLE",
    "SOL_UNCHECKED_ERC20_TRANSFER",
    "SOL_SIGNATURE_ECRECOVER_RAW",
    "SOLANA_RAW_ACCOUNTINFO_SIGNER_GAP",
    "SOLANA_ARBITRARY_CPI_INVOKE",
    "SYS_UNSAFE_MEM_SINK",
    "APP_CMD_EXEC_SINK",
    "APP_UNSAFE_DESERIALIZE",
    "APP_SSRF_FETCH_SINK",
    "CI_GH_ACTIONS_EXPR_INJECTION",
    "GO_TLS_INSECURE_SKIP_VERIFY",
})

# Anti-Slop patterns for technical English/Russian/Slovak outreach
_OUTREACH_SLOP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AI greeting cliché", re.compile(r"(?i)(i hope this (?:email|message) finds you well|hope you(?:'re| are) doing (?:great|well)|i(?:'m| am) reaching out)")),
    ("AI buzzword cliché", re.compile(r"(?i)\b(delve|tapestry|game[- ]changer|synergy|in today['’]s (?:rapidly|fast|modern)|navigate the complexities|plays a crucial role|leverage our cutting[- ]edge|holistic approach)\b")),
    ("Unresolved placeholder", re.compile(r"\[(?:TODO|TBD|INSERT[^\]]*|COMPANY|NAME|FOUNDER|LINK|YOUR[^\]]*)\]", re.I)),
    ("Markdown formatting in plain email", re.compile(r"(\*\*[^*\n]{2,60}\*\*|^#{1,4}\s)", re.M)),
    ("Emoji noise", re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")),
    ("Exclamation hype", re.compile(r"!")),
)


def _gh_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    if SECRETS_FILE.is_file():
        for ln in SECRETS_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            if ln.startswith("GITHUB_TOKEN="):
                return ln.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _gh_get(url: str, timeout: int = 12) -> Any:
    headers = {"User-Agent": _UA, "Accept": "application/vnd.github+json"}
    tok = _gh_token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read(4_000_000).decode("utf-8", "ignore"))


def _write_private_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".ma_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def filter_and_score_target(repo_meta: dict[str, Any], *, max_push_age_days: int = 7) -> dict[str, Any]:
    """Deterministically screen and score a GitHub repository as a Micro-Audit client candidate."""
    full_name = str(repo_meta.get("full_name") or "").strip()
    if "/" not in full_name:
        return {"accepted": False, "score": 0, "reason": "invalid_full_name"}
    owner, name = full_name.split("/", 1)
    owner_low = owner.lower()

    if bool(repo_meta.get("fork")) or bool(repo_meta.get("archived")) or bool(repo_meta.get("disabled")):
        return {"accepted": False, "score": 0, "reason": "fork_or_archived"}
    if owner_low in _LARGE_SEC_TEAM_ORGS:
        return {"accepted": False, "score": 0, "reason": "large_internal_security_team"}

    stars = int(repo_meta.get("stargazers_count") or 0)
    if stars < 20 or stars > 3000:
        return {"accepted": False, "score": 0, "reason": f"stars_out_of_range:{stars}"}

    desc = str(repo_meta.get("description") or "")
    topics = " ".join(str(t) for t in (repo_meta.get("topics") or []))
    blob = f"{full_name} {desc} {topics}"
    if _TUTORIAL_NOISE_RX.search(blob):
        return {"accepted": False, "score": 0, "reason": "tutorial_or_boilerplate"}

    pushed_at = str(repo_meta.get("pushed_at") or "")
    push_age_days: float | None = None
    if pushed_at:
        try:
            pdt = dt.datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
            push_age_days = max(0.0, (dt.datetime.now(dt.timezone.utc) - pdt).total_seconds() / 86400.0)
            if push_age_days > float(max_push_age_days):
                return {"accepted": False, "score": 0, "reason": f"stale_commits:{push_age_days:.1f}d"}
        except Exception:
            pass

    homepage = str(repo_meta.get("homepage") or "").strip()
    lang = str(repo_meta.get("language") or "").strip()
    lang_low = lang.lower()

    score = 0
    if lang_low in ("solidity", "rust", "go", "c++", "c", "typescript", "python"):
        score += 22
    if _HIGH_VALUE_DOMAIN_RX.search(blob):
        score += 28
    if homepage.startswith(("http://", "https://")) and "github.com" not in homepage.lower():
        score += 18
    if 50 <= stars <= 1200:
        score += 18
    else:
        score += 8
    if push_age_days is not None and push_age_days <= 3.0:
        score += 14
    elif push_age_days is not None:
        score += 7

    final_score = max(0, min(100, score))
    if final_score < 55:
        return {"accepted": False, "score": final_score, "reason": f"low_client_fit:{final_score}"}

    return {
        "accepted": True,
        "score": final_score,
        "repo": full_name,
        "language": lang or "Multi",
        "stars": stars,
        "homepage": homepage,
        "description": desc[:200],
        "url": str(repo_meta.get("html_url") or f"https://github.com/{full_name}"),
        "clone_url": str(repo_meta.get("clone_url") or f"https://github.com/{full_name}.git"),
        "pushed_at": pushed_at,
        "expected_usd": 3500.0 if lang_low in ("solidity", "rust") else 2500.0,
    }


def discover_targets(*, languages: tuple[str, ...] = ("Solidity", "Rust", "Go"), limit: int = 10) -> list[dict[str, Any]]:
    """Zero-token GitHub discovery of funded/active startup & protocol repos."""
    cutoff_date = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=7)).strftime("%Y-%m-%d")
    candidates: dict[str, dict[str, Any]] = {}

    for idx, lang in enumerate(languages):
        if idx > 0:
            time.sleep(1.0)
        q = f"language:{lang} stars:20..3000 pushed:>={cutoff_date} fork:false archived:false"
        enc = urllib.parse.quote(q)
        try:
            data = _gh_get(f"https://api.github.com/search/repositories?q={enc}&sort=updated&order=desc&per_page=20")
            for item in (data.get("items") or []) if isinstance(data, dict) else []:
                if not isinstance(item, dict):
                    continue
                res = filter_and_score_target(item)
                if res.get("accepted"):
                    candidates[res["repo"]] = res
        except Exception:
            continue

    ranked = sorted(candidates.values(), key=lambda x: (x["score"], x["stars"]), reverse=True)[:limit]
    TARGETS_CACHE.parent.mkdir(parents=True, exist_ok=True)
    TARGETS_CACHE.write_text(json.dumps(ranked, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if RevenueLedger is not None and ranked:
        try:
            with RevenueLedger() as led:
                for t in ranked:
                    led.upsert_lead(
                        lead_id=f"audit:{t['repo'].lower()}",
                        channel="MICRO_AUDIT",
                        payout_rail="DIRECT_STRIPE",
                        ev_score=int(t["score"]),
                        status="DISCOVERED",
                        title=f"Micro-Audit Target: {t['repo']} ({t['language']})",
                        url=t["url"],
                        expected_usd=float(t.get("expected_usd") or 2500.0),
                    )
        except Exception:
            pass
    return ranked


def filter_high_impact_findings(scan_report: dict[str, Any]) -> list[dict[str, Any]]:
    """Drop theoretical low/info/medium noise; retain strictly high-impact CRITICAL/HIGH findings."""
    kept: list[dict[str, Any]] = []
    for f in scan_report.get("findings") or []:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity") or "").upper()
        rule_id = str(f.get("rule_id") or "")
        if sev not in ("CRITICAL", "HIGH"):
            continue
        if rule_id not in _HIGH_IMPACT_RULES:
            continue
        kept.append(f)
    return kept


def slopcheck_outreach(text: str, *, max_words: int = 200) -> dict[str, Any]:
    """Fail-closed Anti-Slop gate for concise human-grade technical outreach drafts."""
    raw = (text or "").strip()
    issues: list[str] = []
    words = re.findall(r"\b\w+\b", raw)
    word_count = len(words)
    if word_count < 35:
        issues.append(f"too_short:{word_count}_words")
    if word_count > max_words:
        issues.append(f"too_long:{word_count}>{max_words}_words")
    if raw.count("—") > 1:
        issues.append("em_dash_spam")
    for label, rx in _OUTREACH_SLOP_PATTERNS:
        if rx.search(raw):
            issues.append(label)
    if not re.search(r"[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}:\d+", raw):
        issues.append("missing_exact_file_line_reference")
    return {
        "passed": len(issues) == 0,
        "word_count": word_count,
        "issues": issues,
    }


def build_outreach_dossier(
    *,
    repo: str,
    finding: dict[str, Any],
    homepage: str = "",
    audit_days: str = "3-5 day",
    audit_fee_usd: int = 2500,
) -> dict[str, Any]:
    """Compose a concise (<= 200 words), zero-slop, evidence-backed technical outreach draft."""
    file_loc = f"{finding['file']}:{finding['line']}"
    rule_id = str(finding.get("rule_id") or "HIGH_RISK_SINK")
    cwe = str(finding.get("cwe") or "CWE")
    snippet = str(finding.get("snippet") or "").replace("**", "").strip()[:110]
    risk = str(finding.get("description") or "").replace("`", "").replace("—", "-").strip()
    fix = str(finding.get("remediation") or "").replace("`", "").replace("—", "-").strip()

    body = (
        f"Subject: Security finding in {repo} ({file_loc})\n\n"
        f"Hi {repo.split('/', 1)[0]} team,\n\n"
        f"While reviewing public code in {repo}, I spotted a {finding.get('severity', 'HIGH')} issue "
        f"at {file_loc} ({rule_id}, {cwe}):\n"
        f"  {snippet}\n\n"
        f"Impact: {risk}\n"
        f"Recommended fix: {fix}\n\n"
        f"I verified this strictly against your public repository without touching any live infrastructure "
        f"and can share a minimal regression test and patch diff if helpful.\n\n"
        f"If you want a focused {audit_days} security review covering this codebase "
        f"(fixed scope, reproducible test cases, and patch verification for ${audit_fee_usd:,}), "
        f"reply here and we can lock scope."
    )
    # Normalize any accidental double spaces or em-dashes
    body = body.replace("—", "-").replace("!", ".")
    slop = slopcheck_outreach(body)
    ev_hash = hashlib.sha256(f"{repo}|{file_loc}|{rule_id}|{snippet}".encode("utf-8")).hexdigest()[:24]
    return {
        "repo": repo,
        "homepage": homepage,
        "file_line": file_loc,
        "rule_id": rule_id,
        "severity": finding.get("severity"),
        "cwe": cwe,
        "evidence_ref": f"audit_sha256:{ev_hash}",
        "draft_text": body,
        "slopcheck": slop,
    }


def _clone_target_isolated(target: str) -> tuple[Path, str, Path | None, float]:
    """Resolve local path or clone GitHub repo safely (Worker-first optional, local hookless fallback)."""
    t0 = time.monotonic()
    raw = target.strip()
    cand = Path(raw)
    if cand.exists():
        resolved = cand.resolve()
        return resolved, resolved.name, None, round(time.monotonic() - t0, 2)

    m_url = _SAFE_GH_URL_RX.match(raw)
    m_short = _SAFE_OWNER_REPO_RX.match(raw) if not m_url else None
    if m_url:
        owner, repo = m_url.group(1), m_url.group(2)
    elif m_short:
        owner, repo = m_short.group(1), m_short.group(2)
    else:
        raise ValueError(f"Expected local path, owner/repo, or https://github.com/owner/repo; got {target!r}")
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Invalid repository path segments")

    repo_slug = f"{owner}/{repo}"
    clone_url = f"https://github.com/{repo_slug}.git"
    tmp_dir = Path(tempfile.mkdtemp(prefix="micro_audit_"))
    dest = tmp_dir / repo
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/echo"}
    r = subprocess.run(
        [
            "git", "clone", "--depth", "1", "--single-branch", "--no-tags",
            "-c", "core.hooksPath=/dev/null", "-c", "core.symlinks=false",
            "-c", "protocol.file.allow=never", "-c", "submodule.recurse=false",
            clone_url, str(dest),
        ],
        capture_output=True, text=True, env=env, timeout=60,
    )
    if r.returncode != 0 or not dest.is_dir():
        shutil.rmtree(tmp_dir, ignore_errors=True)
        raise RuntimeError(f"Safe shallow clone failed for {repo_slug}: {(r.stderr or r.stdout)[:200]}")
    return dest, repo_slug, tmp_dir, round(time.monotonic() - t0, 2)


def triage_target(
    target: str,
    *,
    notify_tg: bool = False,
    drafts_dir: Path | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Deep-triage target, filter strictly to CRITICAL/HIGH, generate 0600 Anti-Slop dossier."""
    out_dir = drafts_dir or DRAFTS_DIR
    tmp_cleanup: Path | None = None
    t0 = time.monotonic()
    try:
        scan_path, repo_slug, tmp_cleanup, _ = _clone_target_isolated(target)
        scan_rep = auditor.scan_target(scan_path, max_findings=30)
        high_findings = filter_high_impact_findings(scan_rep)
        refuted_count = 0
        if high_findings and refute_scan_report is not None:
            ref_res = refute_scan_report({"findings": high_findings}, scan_path, db_path=db_path)
            high_findings = ref_res["survived"]
            refuted_count = int(ref_res["refuted_count"])
        elapsed_s = round(time.monotonic() - t0, 2)
        lead_id = f"audit:{re.sub(r'[^a-z0-9._/-]+', '_', repo_slug.lower())}"

        if not high_findings:
            if RevenueLedger is not None:
                try:
                    with RevenueLedger(db_path=db_path) as led:
                        led.upsert_lead(
                            lead_id=lead_id,
                            channel="MICRO_AUDIT",
                            payout_rail="DIRECT_STRIPE",
                            ev_score=0,
                            status="DROPPED",
                            title=f"Micro-Audit: {repo_slug}",
                            url=f"https://github.com/{repo_slug}" if "/" in repo_slug else str(scan_path),
                            sandbox_sec=elapsed_s,
                            drop_reason="no_high_impact_findings",
                        )
                except Exception:
                    pass
            return {
                "ok": True,
                "qualified": False,
                "repo": repo_slug,
                "files_scanned": scan_rep["files_scanned"],
                "high_impact_count": 0,
                "reason": "Zero verifiable CRITICAL/HIGH findings — suppressed (Evidence-Only Alerting).",
            }

        top = high_findings[0]
        dossier = build_outreach_dossier(repo=repo_slug, finding=top)
        if not dossier["slopcheck"]["passed"]:
            return {
                "ok": False,
                "qualified": False,
                "repo": repo_slug,
                "error": f"Anti-Slop gate rejected draft: {dossier['slopcheck']['issues']}",
            }

        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", repo_slug)[:40].strip("_") or "target"
        draft_id = f"ma_{slug}_{dossier['evidence_ref'].split(':')[-1][:8]}"
        record = {
            "draft_id": draft_id,
            "lead_id": lead_id,
            "status": "PENDING_APPROVAL",
            "created_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            "repo": repo_slug,
            "files_scanned": scan_rep["files_scanned"],
            "high_impact_count": len(high_findings),
            "top_finding": top,
            "evidence_ref": dossier["evidence_ref"],
            "slopcheck": dossier["slopcheck"],
            "draft_text": dossier["draft_text"],
        }
        json_path = out_dir / f"{draft_id}.json"
        txt_path = out_dir / f"{draft_id}.txt"
        _write_private_file(json_path, json.dumps(record, ensure_ascii=False, indent=2) + "\n")
        _write_private_file(txt_path, dossier["draft_text"] + "\n")

        if RevenueLedger is not None:
            try:
                with RevenueLedger(db_path=db_path) as led:
                    led.upsert_lead(
                        lead_id=lead_id,
                        channel="MICRO_AUDIT",
                        payout_rail="DIRECT_STRIPE",
                        ev_score=85 if top["severity"] == "CRITICAL" else 74,
                        status="POC_VERIFIED",
                        title=f"{repo_slug} ({top['rule_id']} @ {dossier['file_line']})",
                        url=f"https://github.com/{repo_slug}" if "/" in repo_slug else str(scan_path),
                        expected_usd=2500.0,
                        sandbox_sec=elapsed_s,
                        evidence_ref=dossier["evidence_ref"],
                    )
            except Exception:
                pass

        if notify_tg and send_telegram_text is not None:
            btns = [
                [
                    ("✅ Approve Draft", f"/purple micro approve {draft_id}"),
                    ("❌ Drop", f"/purple micro drop {draft_id}"),
                    ("💤 Snooze", f"/purple micro snooze {draft_id}"),
                ]
            ]
            send_telegram_text(
                f"🎯 [MICRO-AUDIT LEAD | {repo_slug}]\n"
                f"• Finding: [{top['severity']}] {top['rule_id']} @ {dossier['file_line']}\n"
                f"• Evidence: {dossier['evidence_ref']} | Words: {dossier['slopcheck']['word_count']} (Anti-Slop PASS)\n"
                f"• Draft (0600): {txt_path}\n\n"
                f"{dossier['draft_text'][:900]}",
                buttons=btns,
                mirror_source="micro_audit_engine",
            )

        return {
            "ok": True,
            "qualified": True,
            "draft_id": draft_id,
            "draft_path": str(txt_path),
            "evidence_ref": dossier["evidence_ref"],
            "high_impact_count": len(high_findings),
            "slopcheck": dossier["slopcheck"],
            "draft_text": dossier["draft_text"],
        }
    finally:
        if tmp_cleanup is not None:
            shutil.rmtree(tmp_cleanup, ignore_errors=True)


def handle_draft_action(action: str, draft_id: str, *, drafts_dir: Path | None = None, db_path: Path | None = None) -> dict[str, Any]:
    """Handle human-in-the-loop Telegram button action (`approve`, `drop`, `snooze`). Never auto-sends externally."""
    did = (draft_id or "").strip()
    if not _SAFE_DRAFT_ID_RX.fullmatch(did) or ".." in did:
        raise ValueError(f"Invalid draft_id: {draft_id!r}")
    out_dir = drafts_dir or DRAFTS_DIR
    jpath = out_dir / f"{did}.json"
    if not jpath.is_file():
        raise FileNotFoundError(f"Micro-audit draft not found: {did}")
    rec = json.loads(jpath.read_text(encoding="utf-8"))
    act = action.strip().lower()
    if act == "approve":
        rec["status"] = "APPROVED_FOR_OUTREACH"
        ledger_st = "SUBMITTED"
    elif act == "drop":
        rec["status"] = "DROPPED"
        ledger_st = "DROPPED"
    elif act == "snooze":
        rec["status"] = "SNOOZED"
        rec["snooze_until"] = int(time.time() + 72 * 3600)
        ledger_st = ""
    else:
        raise ValueError(f"Unsupported draft action: {action!r}")

    _write_private_file(jpath, json.dumps(rec, ensure_ascii=False, indent=2) + "\n")
    if ledger_st and RevenueLedger is not None and rec.get("lead_id"):
        try:
            with RevenueLedger(db_path=db_path) as led:
                led.transition_status(
                    str(rec["lead_id"]),
                    ledger_st,
                    evidence_ref=str(rec.get("evidence_ref") or ""),
                    drop_reason="dropped_by_operator" if ledger_st == "DROPPED" else "",
                )
        except Exception:
            pass
    return rec


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="micro_audit_engine.py", description="Value-First Micro-Audit Lead Engine")
    sub = ap.add_subparsers(dest="cmd")

    p_d = sub.add_parser("discover", help="Discover active startup/protocol repos (0 tokens)")
    p_d.add_argument("--limit", type=int, default=8)
    p_d.add_argument("--json", action="store_true")

    p_t = sub.add_parser("triage", help="Deep-triage a target repo/path and generate Anti-Slop dossier")
    p_t.add_argument("target")
    p_t.add_argument("--notify-tg", action="store_true")
    p_t.add_argument("--json", action="store_true")

    for act in ("approve", "drop", "snooze"):
        p_a = sub.add_parser(act, help=f"{act.title()} a pending micro-audit draft")
        p_a.add_argument("draft_id")

    args = ap.parse_args(argv if argv is not None else sys.argv[1:])
    cmd = args.cmd or "discover"

    if cmd == "discover":
        items = discover_targets(limit=getattr(args, "limit", 8))
        if getattr(args, "json", False):
            print(json.dumps(items, ensure_ascii=False, indent=2))
            return 0
        print(f"🎯 **[MICRO-AUDIT TARGET DISCOVERY | {len(items)} HIGH-FIT REPOS (0 TOKENS)]**")
        for i, it in enumerate(items, 1):
            print(f"{i}. **[{it['score']}/100]** `{it['repo']}` ({it['language']}, ★{it['stars']}) — {it['description'][:90]}\n   🔗 {it['url']}")
        print("\n💡 Прогнать триаж + Anti-Slop досье: `/purple micro triage <owner/repo>`")
        return 0

    if cmd == "triage":
        res = triage_target(args.target, notify_tg=bool(args.notify_tg))
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0 if res.get("ok") else 1
        if not res.get("qualified"):
            print(f"⚪ **[MICRO-AUDIT TRIAGE | `{res.get('repo', args.target)}`]** {res.get('reason') or res.get('error')}")
            return 0
        print(f"🎯 **[MICRO-AUDIT DOSSIER READY | `{res['draft_id']}`]** (`{res['evidence_ref']}`, `{res['slopcheck']['word_count']}` words, Anti-Slop PASS)")
        print(f"• Saved (`0600`): `{res['draft_path']}`\n")
        print(res["draft_text"])
        return 0

    rec = handle_draft_action(cmd, args.draft_id)
    print(f"✅ Micro-Audit draft `{rec['draft_id']}` -> `{rec['status']}`")
    if cmd == "approve":
        print("\n" + str(rec.get("draft_text") or ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
