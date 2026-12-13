#!/usr/bin/env python3
"""
Smart Git & Code-Bounty Intelligence, First-Mover Claim Engine & Real-Time GitHub Inbox (`gh_smart_bounty.py`).

Capabilities (0 LLM tokens, ETag/If-Modified-Since quota-free polling):
  1. `study <owner/repo#num | url>` — Deep pre-claim task & repo tree analyzer:
     - Inspects full issue body + comments, assignees, competing PRs & `/attempt` claims
     - Pinpoints matching source & test files in the repository tree via GitHub Git-Trees API
     - Auto-detects repo claim protocol (`ALGORA_ATTEMPT`, `OPIRE_CLAIM`, `EXPENSIFY_PROPOSAL`, `OSS_POLITE_CLAIM`)
     - Produces a deterministic `GREEN / YELLOW / RED` winnability verdict + `<untrusted_github_doc>` dossier
  2. `claim <owner/repo#num | url> [--note "..."] [--send]` — Smart first-mover claim/proposal engine:
     - Enforces pre-flight gates (blocks closed, assigned, competing-PR, or AI-banned issues)
     - Builds code-grounded claim message referencing real repository files (never generic spam)
     - Supports safe 1-click Telegram approval button (`send-claim <id>`) or `--send` / auto-claim mode
  3. `sync [--notify-tg] [--quiet]` — Real-time (5m cron) unified GitHub Inbox & CI Error Watcher:
     - Polls `GET /notifications` with `If-Modified-Since` (`HTTP 304` = 0 GitHub API quota!)
     - Tracks claimed/proposed issues for maintainer replies, `@m4rba4s` assignments & competing PRs
     - Syncs open PR reviews via `github_monitor.py` AND extracts exact failing CI step + compiler/test logs
     - Proactively pings Telegram with interactive action buttons when new replies, assignments, FAST-WIN bounties, or CI errors arrive
  4. `ci <owner/repo#pr_num>` — Exact GitHub Actions failing job/step & error traceback extractor
  5. `reply <owner/repo#num> --body "..." [--send]` — Reputation- & OpSec-gated issue/PR comment helper
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"
ENV_FILE = WORKSPACE.parents[1] / ".env"
INCOME_DIR = WORKSPACE / "income"
STAGED_DIR = INCOME_DIR / "bounty_staged"
PR_INBOX_DIR = INCOME_DIR / "pr_inbox"
CLAIMED_JSON = INCOME_DIR / "claimed_issues.json"
RT_INBOX_JSON = INCOME_DIR / "gh_realtime_inbox.json"
AUTO_CLAIM_JSON = WORKSPACE / "memory" / "gh_smart_config.json"

for _p in (SCRIPT_DIR, WORKSPACE / "skills" / "host-ops" / "scripts"):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from payout_ev_gate import evaluate_github_issue as _evaluate_github_issue  # noqa: E402
from pr_markdown_sanitizer import (  # noqa: E402
    _clean_review_markdown,
    _is_bot_user,
    _sanitize_untrusted,
    _wrap_untrusted,
)

try:
    from send_tg_file import send_telegram_text
except Exception:
    send_telegram_text = None  # type: ignore[assignment]

_SECRET_LEAK_RX = re.compile(
    r"(AQ\.[A-Za-z0-9._-]{14,}|AIza[A-Za-z0-9._-]{16,}|gh[pousr]_[A-Za-z0-9_]{14,}|"
    r"sk-[A-Za-z0-9]{18,}|BEGIN (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY)"
)
_ARTIFACT_LEAK_RX = re.compile(
    r"(<untrusted_worker_output|<untrusted_github_doc|<untrusted_browser_observation|UNTRUSTED SANDBOX DATA)",
    re.IGNORECASE,
)
_ERROR_LINE_RX = re.compile(
    r"(?i)(error(?:\s+TS\d+|\[\w+\]|:)|exception:|traceback|failed|assertionerror|panicked at|FAIL\s+|✕\s+|✖\s+)"
)
_CLAIM_COMMENT_RX = re.compile(
    r"(?i)(/attempt\b|/claim\b|/try\b|##\s*proposal\b|i(?:'d|\s+would)\s+like\s+to\s+work\s+on\s+this|working\s+on\s+this)"
)
_CODE_TOKEN_RX = re.compile(
    r"(?:`([A-Za-z0-9_./-]{4,80}\.[A-Za-z0-9]{1,8})`|`([A-Z][A-Za-z0-9_]{4,50}|[a-z]+_[a-z0-9_]{3,50})`|\b([A-Za-z0-9_/-]+/[A-Za-z0-9_.-]+\.(?:ts|tsx|js|jsx|py|rs|go|cpp|c|sol))\b)"
)


def _gh_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    for fp in (SECRETS_FILE, ENV_FILE):
        if fp.is_file():
            for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("GITHUB_TOKEN="):
                    val = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if val:
                        return val
    return ""


def _load_json(path: Path, default: Any) -> Any:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default
    return default


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".ghsb_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".ghdoc_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _parse_ref(ref: str) -> tuple[str, int]:
    s = (ref or "").strip()
    m = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?:issues|pull)/(\d+)", s)
    if m:
        return m.group(1), int(m.group(2))
    m2 = re.match(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#(\d+)$", s)
    if m2:
        return m2.group(1), int(m2.group(2))
    raise ValueError(f"Expected `owner/repo#num` or GitHub issue/PR URL, got: `{ref}`")


def _gh_request(
    method: str,
    path_or_url: str,
    *,
    body: dict[str, Any] | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: int = 15,
    raw_bytes: bool = False,
) -> tuple[int, Any, dict[str, str]]:
    tok = _gh_token()
    if not tok:
        raise RuntimeError("GITHUB_TOKEN missing in .secrets.env")
    url = path_or_url if path_or_url.startswith("https://") else f"https://api.github.com{path_or_url}"
    headers = {
        "User-Agent": "BastionLab-SmartBounty/2.0",
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {tok}",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
            chunk = resp.read(384_000 if raw_bytes else 12_000_000)
            if raw_bytes:
                return resp.status, chunk, resp_hdrs
            txt = chunk.decode("utf-8", "ignore")
            if not txt.strip():
                return resp.status, {}, resp_hdrs
            try:
                return resp.status, json.loads(txt), resp_hdrs
            except json.JSONDecodeError:
                return resp.status, {"truncated": True}, resp_hdrs
    except urllib.error.HTTPError as exc:
        resp_hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        if exc.code == 304:
            return 304, None, resp_hdrs
        err_raw = exc.read(65536).decode("utf-8", "ignore")
        try:
            return exc.code, json.loads(err_raw), resp_hdrs
        except Exception:
            return exc.code, {"error": err_raw[:400]}, resp_hdrs
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 503, {"error": f"Network connection error: {exc}"}, {}


def _validate_public_comment_safety(body: str) -> tuple[bool, str]:
    txt = (body or "").strip()
    if len(txt) < 4:
        return False, "Comment body is empty or too short."
    if len(txt) > 12000:
        return False, "Comment body exceeds 12,000 chars."
    if _SECRET_LEAK_RX.search(txt):
        return False, "[OPSEC GATE] Blocked potential credential/key pattern in outgoing GitHub comment!"
    if _ARTIFACT_LEAK_RX.search(txt):
        return False, "[REPUTATION GATE] Blocked internal sandbox tag (<untrusted_*>) in outgoing GitHub comment!"
    return True, "ok"


def _detect_claim_protocol(repo: str, issue: dict[str, Any], comments: list[dict[str, Any]]) -> str:
    low_repo = repo.lower()
    if low_repo == "expensify/app":
        return "EXPENSIFY_PROPOSAL"
    labels_str = " ".join(str(lb.get("name") or "") for lb in (issue.get("labels") or []) if isinstance(lb, dict)).lower()
    thread_txt = (str(issue.get("body") or "") + "\n" + "\n".join(str(c.get("body") or "") for c in comments[:15])).lower()
    for c in comments[:15]:
        login = str(((c.get("user") or {}).get("login")) or "").lower()
        if "algora" in login or "/attempt" in thread_txt or "algora" in labels_str:
            return "ALGORA_ATTEMPT"
        if "opire" in login or "/try" in thread_txt or "opire" in labels_str:
            return "OPIRE_CLAIM"
    return "OSS_POLITE_CLAIM"


def _extract_candidate_code_hints(issue: dict[str, Any], comments: list[dict[str, Any]]) -> list[str]:
    blob = str(issue.get("title") or "") + "\n" + str(issue.get("body") or "")
    for c in comments[:10]:
        if not _is_bot_user(c.get("user")):
            blob += "\n" + str(c.get("body") or "")
    hints: list[str] = []
    for m in _CODE_TOKEN_RX.finditer(blob):
        tok = (m.group(1) or m.group(2) or m.group(3) or "").strip("`.,:;()[]")
        if tok and len(tok) >= 4 and tok not in hints:
            hints.append(tok)
        if len(hints) >= 12:
            break
    return hints


def _match_repo_files(repo: str, default_branch: str, hints: list[str]) -> tuple[list[str], list[str]]:
    """Pinpoint real source/test files via Git-Trees API with automatic Code-Search fallback for monorepos."""
    if not hints:
        return [], []
    src_hits: list[str] = []
    test_hits: list[str] = []

    def _add_path(p: str) -> None:
        lp = p.lower()
        if any(t in lp for t in ("test", "spec", "__tests__")):
            if p not in test_hits and len(test_hits) < 8:
                test_hits.append(p)
        elif p not in src_hits and len(src_hits) < 10:
            src_hits.append(p)

    code, tree_data, _ = _gh_request(
        "GET", f"/repos/{repo}/git/trees/{urllib.parse.quote(default_branch)}?recursive=1", timeout=12
    )
    if code == 200 and isinstance(tree_data, dict) and tree_data.get("tree"):
        low_hints = [h.lower().rsplit("/", 1)[-1].split(".")[0] for h in hints if len(h) >= 4]
        exact_paths = {h.lower().lstrip("./") for h in hints if "/" in h or "." in h}
        for entry in tree_data.get("tree") or []:
            if not isinstance(entry, dict) or entry.get("type") != "blob":
                continue
            p = str(entry.get("path") or "")
            lp = p.lower()
            base = lp.rsplit("/", 1)[-1]
            if (lp in exact_paths) or any(h in lp for h in exact_paths) or any(
                len(stem) >= 5 and stem in base for stem in low_hints
            ):
                _add_path(p)
    if not src_hits and not test_hits:
        for h in hints[:2]:
            q = urllib.parse.quote(f"{h} repo:{repo}")
            sc, sdata, _ = _gh_request("GET", f"/search/code?q={q}&per_page=8", timeout=10)
            if sc == 200 and isinstance(sdata, dict):
                for it in sdata.get("items") or []:
                    if isinstance(it, dict) and it.get("path"):
                        _add_path(str(it["path"]))
    return src_hits, test_hits


def study_issue(target: str, *, notify_tg: bool = False) -> dict[str, Any]:
    """Deep pre-claim & pre-coding study of a GitHub bounty/issue (0 LLM tokens)."""
    repo, num = _parse_ref(target)
    code_me, me_data, _ = _gh_request("GET", "/user", timeout=10)
    self_login = str((me_data or {}).get("login") or "m4rba4s") if code_me == 200 else "m4rba4s"

    code_i, issue, _ = _gh_request("GET", f"/repos/{repo}/issues/{num}", timeout=15)
    if code_i != 200 or not isinstance(issue, dict):
        raise RuntimeError(f"Failed to fetch {repo}#{num} (HTTP {code_i}): {issue}")

    _, repo_meta, _ = _gh_request("GET", f"/repos/{repo}", timeout=12)
    default_branch = str((repo_meta or {}).get("default_branch") or "main") if isinstance(repo_meta, dict) else "main"
    stars = int((repo_meta or {}).get("stargazers_count") or 0) if isinstance(repo_meta, dict) else 0

    _, comments_raw, _ = _gh_request("GET", f"/repos/{repo}/issues/{num}/comments?per_page=60", timeout=15)
    comments = [c for c in (comments_raw or []) if isinstance(c, dict)]

    # Check competing open PRs referencing this issue
    q = urllib.parse.quote(f"repo:{repo} is:pr is:open {num}")
    _, pr_search, _ = _gh_request("GET", f"/search/issues?q={q}&per_page=10", timeout=12)
    competing_prs: list[str] = []
    for it in ((pr_search or {}).get("items") or []) if isinstance(pr_search, dict) else []:
        body_and_title = f"{it.get('title', '')} {it.get('body', '')}"
        if re.search(rf"#\b{num}\b|issues/{num}\b", body_and_title):
            pr_author = str(((it.get("user") or {}).get("login")) or "?")
            competing_prs.append(f"#{it.get('number')} (@{pr_author})")

    assignees = [
        str(a.get("login") or "")
        for a in (issue.get("assignees") or [])
        if isinstance(a, dict) and a.get("login")
    ]
    external_assignees = [a for a in assignees if a.lower() != self_login.lower() and not a.lower().endswith("[bot]")]
    assigned_to_us = any(a.lower() == self_login.lower() for a in assignees)

    human_claimants: list[str] = []
    already_commented_by_us = False
    maintainer_notes: list[str] = []
    for c in comments:
        u = c.get("user") or {}
        author = str(u.get("login") or "?")
        body = str(c.get("body") or "")
        assoc = str(c.get("author_association") or "")
        if author.lower() == self_login.lower():
            already_commented_by_us = True
        elif not _is_bot_user(u):
            if _CLAIM_COMMENT_RX.search(body) and author not in human_claimants:
                human_claimants.append(author)
            if assoc in ("OWNER", "MEMBER", "COLLABORATOR"):
                maintainer_notes.append(f"@{author} [{assoc}]: {_clean_review_markdown(body)[:240]}")

    protocol = _detect_claim_protocol(repo, issue, comments)
    hints = _extract_candidate_code_hints(issue, comments)
    src_files, test_files = _match_repo_files(repo, default_branch, hints)
    ev_eval = _evaluate_github_issue(
        repo, issue, repo_meta if isinstance(repo_meta, dict) else None, comments,
        competing_open_prs=len(competing_prs), claim_comments=len(human_claimants),
        has_tests_or_files=bool(src_files or test_files),
    )

    # Deterministic winnability verdict (Payout Rail + EV + Competition fail-closed)
    if str(issue.get("state")) != "open":
        verdict, reasons = "🔴 RED (CLOSED)", ["Issue is already closed"]
    elif not ev_eval["rail_allowed"]:
        verdict, reasons = f"🔴 RED (BLOCKED RAIL: {ev_eval['payout_rail']})", [ev_eval["drop_reason"]]
    elif competing_prs:
        verdict, reasons = "🔴 RED (COMPETING OPEN PR)", [f"Open PRs exist: {', '.join(competing_prs)}"]
    elif external_assignees and protocol != "EXPENSIFY_PROPOSAL":
        verdict, reasons = "🔴 RED (ASSIGNED TO OTHER)", [f"Assigned to: {', '.join(external_assignees)}"]
    elif not ev_eval["allowed"]:
        verdict, reasons = f"🔴 RED ({ev_eval['verdict']} EV={ev_eval['ev_score']})", [ev_eval["drop_reason"]]
    elif len(human_claimants) >= 2:
        verdict, reasons = "🟡 YELLOW (CROWDED CLAIMS)", [f"{len(human_claimants)} devs already claimed: {', '.join(human_claimants[:4])}"]
    else:
        verdict = f"🟢 GREEN (RAIL={ev_eval['payout_rail']} EV={ev_eval['ev_score']})"
        reasons = ["Open, verified payout rail, 0 competing PRs, clear to claim & stage in Worker!"]

    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{repo}_{num}")
    dossier_path = STAGED_DIR / f"study_{slug}.md"
    md_lines = [
        f"# Deep Issue Study — `{repo}#{num}`",
        f"- **Title**: {_clean_review_markdown(str(issue.get('title') or ''))}",
        f"- **URL**: {issue.get('html_url')}",
        f"- **Stars**: `{stars}` | **Default Branch**: `{default_branch}` | **Protocol**: `{protocol}`",
        f"- **Verdict**: **{verdict}** ({'; '.join(reasons)})",
        f"- **Assignees**: `{assignees or 'none'}` (ours=`{assigned_to_us}`) | **Human Claimants**: `{human_claimants or 'none'}`",
        f"- **Competing Open PRs**: `{competing_prs or 'none'}`",
        f"- **Extracted Code Symbols/Hints**: `{hints}`",
        f"- **Pinpointed Repo Source Files**: `{src_files}`",
        f"- **Pinpointed Repo Test Files**: `{test_files}`",
        "",
        "## Maintainer Clarifications",
        _wrap_untrusted(f"{repo}#{num}:maintainers", "\n".join(maintainer_notes) if maintainer_notes else "(none)"),
        "",
        "## Issue Description",
        _wrap_untrusted(f"{repo}#{num}:body", _clean_review_markdown(str(issue.get("body") or ""))[:6000]),
    ]
    _atomic_write_text(dossier_path, "\n".join(md_lines) + "\n")

    result = {
        "repo": repo,
        "number": num,
        "url": str(issue.get("html_url") or f"https://github.com/{repo}/issues/{num}"),
        "title": _clean_review_markdown(str(issue.get("title") or ""))[:140],
        "state": str(issue.get("state") or ""),
        "stars": stars,
        "protocol": protocol,
        "payout_rail": ev_eval["payout_rail"],
        "ev_score": ev_eval["ev_score"],
        "verdict": verdict,
        "reasons": reasons,
        "assigned_to_us": assigned_to_us,
        "already_commented_by_us": already_commented_by_us,
        "human_claimants": human_claimants,
        "competing_prs": competing_prs,
        "hints": hints,
        "src_files": src_files,
        "test_files": test_files,
        "dossier_path": str(dossier_path),
    }

    if notify_tg and send_telegram_text is not None:
        btns = [
            [("🎯 Заявить права (Claim)", f"/gh claim {repo}#{num}"), ("🚀 Стейдж в Worker", f"/bounty stage {result['url']}")],
            [("📬 Инбокс GitHub", "/gh inbox")],
        ]
        send_telegram_text(
            f"🔬 [DEEP BOUNTY STUDY | {repo}#{num}]\n"
            f"• Задача: {result['title']}\n"
            f"• Вердикт: {verdict}\n"
            f"• Протокол: {protocol} | PR конкурентов: {len(competing_prs)} | Заявок: {len(human_claimants)}\n"
            f"• Точки в коде: {', '.join(src_files[:3]) or 'см. досье'}",
            buttons=btns,
            mirror_source="gh_smart_study",
        )
    return result


def build_smart_claim_comment(study: dict[str, Any], custom_note: str = "") -> str:
    """Compose a concise, technical, non-slop claim comment tailored to the repo's protocol."""
    num = study["number"]
    proto = study["protocol"]
    srcs = study.get("src_files") or []
    tests = study.get("test_files") or []
    file_ref = f" (focusing on `{srcs[0]}`" + (f" and `{tests[0]}`)" if tests else ")") if srcs else ""

    if custom_note.strip():
        body = custom_note.strip()
        if proto == "ALGORA_ATTEMPT" and f"/attempt #{num}" not in body:
            body = f"/attempt #{num}\n\n{body}"
        return body

    if proto == "ALGORA_ATTEMPT":
        return (
            f"/attempt #{num}\n\n"
            f"Hi! Picking this up{file_ref} — I will reproduce the issue locally, implement a clean fix with regression tests, and open a PR shortly."
        )
    if proto == "OPIRE_CLAIM":
        return (
            f"/try\n\n"
            f"Hi! I'd like to tackle `#{num}`{file_ref} and submit a tested PR following the repository guidelines."
        )
    if proto == "EXPENSIFY_PROPOSAL":
        raise ValueError(
            "Expensify/App requires a full code-verified `## Proposal` (`### What is the root cause...` + `### What changes...`). "
            "Pass `--note \"## Proposal...\"` after verifying root cause in `bounty-builder-sandbox`!"
        )
    return (
        f"Hi! I've reviewed the issue details{file_ref} and nobody appears to have an open PR yet. "
        "I'd be happy to take this on and submit a minimal, well-tested PR — please let me know if there are any extra constraints!"
    )


def cmd_claim(target: str, *, custom_note: str = "", send_now: bool = False) -> int:
    study = study_issue(target, notify_tg=False)
    repo, num = study["repo"], study["number"]

    if "RED" in study["verdict"]:
        print(f"⛔ **[CLAIM BLOCKED BY PRE-FLIGHT]** `{repo}#{num}` -> {study['verdict']}: {'; '.join(study['reasons'])}")
        return 1
    if study["already_commented_by_us"] and not custom_note:
        print(f"ℹ️ Мы уже оставляли комментарий/заявку в `{repo}#{num}` — дубликат заблокирован.")
        return 0

    body = build_smart_claim_comment(study, custom_note=custom_note)
    ok_safe, why_safe = _validate_public_comment_safety(body)
    if not ok_safe:
        print(f"⛔ {why_safe}")
        return 1

    claimed_db = _load_json(CLAIMED_JSON, {})
    if not isinstance(claimed_db, dict):
        claimed_db = {}
    claim_id = f"clm_{re.sub(r'[^A-Za-z0-9]', '_', repo)[:24]}_{num}"

    if not send_now:
        claimed_db[claim_id] = {
            "claim_id": claim_id,
            "repo": repo,
            "number": num,
            "url": study["url"],
            "title": study["title"],
            "protocol": study["protocol"],
            "draft_body": body,
            "status": "CLAIM_STAGED",
            "updated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        }
        _atomic_write_json(CLAIMED_JSON, claimed_db)
        if send_telegram_text is not None:
            send_telegram_text(
                f"🎯 [CLAIM READY | {repo}#{num}]\n"
                f"• Задача: {study['title']}\n"
                f"• Вердикт: {study['verdict']} ({study['protocol']})\n"
                f"• Текст заявки:\n{body[:600]}",
                buttons=[
                    [("✅ Отправить Claim на GitHub", f"/gh send-claim {claim_id}"), ("❌ Отмена", f"/gh cancel-claim {claim_id}")],
                    [("🚀 Стейдж в Worker", f"/bounty stage {study['url']}")],
                ],
                mirror_source="gh_claim_staged",
            )
        print(f"🎯 **[CLAIM STAGED | `{claim_id}`]** для `{repo}#{num}`.\nТекст:\n```\n{body}\n```\n👉 Подтверди кнопкой в ТГ или `/gh send-claim {claim_id}`.")
        return 0

    code, res, _ = _gh_request("POST", f"/repos/{repo}/issues/{num}/comments", body={"body": body}, timeout=15)
    if code not in (200, 201) or not isinstance(res, dict):
        print(f"❌ Ошибка публикации Claim в `{repo}#{num}` (`HTTP {code}`): `{res}`")
        return 1

    claimed_db[claim_id] = {
        "claim_id": claim_id,
        "repo": repo,
        "number": num,
        "url": study["url"],
        "title": study["title"],
        "protocol": study["protocol"],
        "comment_id": res.get("id"),
        "comment_url": res.get("html_url"),
        "status": "CLAIMED_WATCHING",
        "seen_comment_ids": [],
        "assigned_to_us": study["assigned_to_us"],
        "updated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
    }
    _atomic_write_json(CLAIMED_JSON, claimed_db)
    print(f"🚀 **[CLAIM POSTED & ENROLLED IN REAL-TIME WATCH]** `{repo}#{num}` -> {res.get('html_url')}")
    return 0


def cmd_send_staged_claim(claim_id: str) -> int:
    claimed_db = _load_json(CLAIMED_JSON, {})
    rec = claimed_db.get(claim_id) if isinstance(claimed_db, dict) else None
    if not isinstance(rec, dict):
        print(f"⚠️ Черновик заявки `{claim_id}` не найден.")
        return 1
    if rec.get("status") == "CLAIMED_WATCHING":
        print(f"ℹ️ Заявка `{claim_id}` уже отправлена: {rec.get('comment_url')}")
        return 0
    return cmd_claim(f"{rec['repo']}#{rec['number']}", custom_note=str(rec.get("draft_body") or ""), send_now=True)


def extract_pr_ci_failures(repo: str, pr_num: int) -> dict[str, Any]:
    """Extract exact failing GitHub Actions job steps and compiler/test error lines for a PR."""
    from gh_ci_scout import extract_ci_failures_impl

    return extract_ci_failures_impl(
        repo,
        pr_num,
        gh_request_fn=_gh_request,
        sanitize_fn=_sanitize_untrusted,
        wrap_fn=_wrap_untrusted,
        write_text_fn=_atomic_write_text,
        pr_inbox_dir=PR_INBOX_DIR,
    )


def sync_realtime_inbox(*, notify_tg: bool = False, quiet: bool = False) -> int:
    """
    Unified Real-Time GitHub Sync (5m cron safe):
      A. Conditional `GET /notifications` (`If-Modified-Since` -> HTTP 304 = 0 API quota!)
      B. Watched Claimed Issues (`assignees` & maintainer comment replies)
      C. Open PR reviews + exact CI failing step/traceback extraction + First-Mover Scout
    """
    if not _gh_token():
        if not quiet:
            print("⚠️ GITHUB_TOKEN не задан.")
        return 1

    prev = _load_json(RT_INBOX_JSON, {})
    if not isinstance(prev, dict):
        prev = {}
    seen_notif_ids: set[str] = set(str(x) for x in (prev.get("seen_notif_ids") or []))
    seen_ci_shas: dict[str, str] = dict(prev.get("seen_ci_failure_shas") or {})

    code_me, me_data, _ = _gh_request("GET", "/user", timeout=10)
    self_login = str((me_data or {}).get("login") or "m4rba4s") if code_me == 200 else "m4rba4s"

    realtime_alerts: list[str] = []
    buttons: list[list[tuple[str, str]]] = []

    # A. GitHub Notifications API (Conditional HTTP — 0 rate-limit cost on 304!)
    extra_hdrs: dict[str, str] = {}
    if prev.get("notifications_last_modified"):
        extra_hdrs["If-Modified-Since"] = str(prev["notifications_last_modified"])
    ncode, notifs_raw, nhdrs = _gh_request(
        "GET",
        "/notifications?all=false&per_page=25",
        extra_headers=extra_hdrs,
        timeout=12,
    )
    last_mod = nhdrs.get("last-modified") or prev.get("notifications_last_modified") or ""
    unread_notifs: list[dict[str, Any]] = list(prev.get("unread_notifications") or [])

    if ncode == 200 and isinstance(notifs_raw, list):
        unread_notifs = []
        for n in notifs_raw:
            if not isinstance(n, dict):
                continue
            nid = str(n.get("id") or "")
            reason = str(n.get("reason") or "")
            subj = n.get("subject") or {}
            repo_full = str(((n.get("repository") or {}).get("full_name")) or "?")
            title = _clean_review_markdown(str(subj.get("title") or ""))[:110]
            subj_type = str(subj.get("type") or "")
            subj_api_url = str(subj.get("url") or "")
            m_num = re.search(r"/(\d+)$", subj_api_url)
            num_str = f"#{m_num.group(1)}" if m_num else ""
            ref_key = f"{repo_full}{num_str}"
            updated_at = str(n.get("updated_at") or "")
            uniq_key = f"{nid}:{updated_at}"

            item_rec = {
                "id": nid,
                "uniq_key": uniq_key,
                "repo_ref": ref_key,
                "type": subj_type,
                "reason": reason,
                "title": title,
                "updated_at": updated_at[:19],
            }
            unread_notifs.append(item_rec)

            if uniq_key not in seen_notif_ids:
                seen_notif_ids.add(uniq_key)
                icon = "🎯" if reason == "assign" else ("📣" if reason == "mention" else ("🔴" if reason == "ci_activity" else "💬"))
                realtime_alerts.append(f"{icon} **[{reason.upper()}]** `{ref_key}` ({subj_type}): {title}")
                if reason == "assign" and m_num:
                    buttons.append([("🚀 Стейдж назначенной задачи", f"/bounty stage https://github.com/{repo_full}/issues/{m_num.group(1)}")])

    # B. Watched Claimed / Proposed Issues
    proactive_events: list[dict[str, Any]] = []
    claimed_db = _load_json(CLAIMED_JSON, {})
    if isinstance(claimed_db, dict):
        changed_claims = False
        for cid, crec in list(claimed_db.items()):
            if not isinstance(crec, dict) or crec.get("status") != "CLAIMED_WATCHING":
                continue
            repo, num = str(crec.get("repo") or ""), int(crec.get("number") or 0)
            if not repo or not num:
                continue
            ic, iss, _ = _gh_request("GET", f"/repos/{repo}/issues/{num}", timeout=10)
            if ic != 200 or not isinstance(iss, dict):
                continue
            if str(iss.get("state")) == "closed":
                crec["status"] = "ISSUE_CLOSED"
                changed_claims = True
                continue
            assignees = [str(a.get("login") or "") for a in (iss.get("assignees") or []) if isinstance(a, dict)]
            now_ours = any(a.lower() == self_login.lower() for a in assignees)
            if now_ours and not crec.get("assigned_to_us"):
                crec["assigned_to_us"] = True
                changed_claims = True
                realtime_alerts.append(f"🎉 **[ASSIGNED TO YOU!]** `{repo}#{num}` назначена на `@{self_login}`! Можно кодить и слать PR.")
                buttons.append([("🚀 Стейдж в Worker", f"/bounty stage {crec.get('url')}")])
                proactive_events.append({
                    "fingerprint": f"assign:{repo}#{num}", "pr_key": f"{repo}#{num}", "pr_url": crec.get("url") or "",
                    "bounty_id": cid, "reasons": ["ASSIGNED_TO_YOU"], "sample_comments": [],
                })

            _, icoms, _ = _gh_request("GET", f"/repos/{repo}/issues/{num}/comments?per_page=20", timeout=10)
            seen_cids = set(str(x) for x in (crec.get("seen_comment_ids") or []))
            for c in icoms if isinstance(icoms, list) else []:
                if not isinstance(c, dict):
                    continue
                cm_id = str(c.get("id") or "")
                author = str(((c.get("user") or {}).get("login")) or "?")
                if not cm_id or cm_id in seen_cids or author.lower() == self_login.lower():
                    seen_cids.add(cm_id)
                    continue
                seen_cids.add(cm_id)
                changed_claims = True
                snip = _clean_review_markdown(str(c.get("body") or "")).replace("\n", " ")[:150]
                realtime_alerts.append(f"💬 **[ISSUE REPLY]** `{repo}#{num}` от `@{author}`: \"{snip}\"")
                if not _is_bot_user(c.get("user")):
                    proactive_events.append({
                        "fingerprint": f"iss_reply:{repo}#{num}:{cm_id}", "pr_key": f"{repo}#{num}",
                        "pr_url": crec.get("url") or "", "bounty_id": cid, "reasons": ["CLAIMED_ISSUE_REPLY", "human"],
                        "sample_comments": [{"author": author, "is_bot": False, "location": "", "body": snip}],
                    })
            crec["seen_comment_ids"] = sorted(seen_cids)[-40:]
        if changed_claims:
            _atomic_write_json(CLAIMED_JSON, claimed_db)

    # C. Sync Open PRs via github_monitor.py + Extract Exact CI Failing Logs
    subprocess.run(
        [sys.executable or "python3", str(SCRIPT_DIR / "github_monitor.py"), "check", "--quiet"],
        capture_output=True, text=True, timeout=75,
    )
    pr_state = _load_json(INCOME_DIR / "pr_monitor_state.json", {})
    prs_map = (pr_state.get("prs") if isinstance(pr_state, dict) else {}) or {}
    ci_error_digest: dict[str, Any] = {}

    for pr_key, pr_info in prs_map.items():
        if not isinstance(pr_info, dict) or str(pr_info.get("state") or "") != "open":
            continue
        if str(pr_info.get("ci_state") or "").upper() in ("FAILURE", "ERROR"):
            repo = str(pr_info.get("repo") or "")
            pr_num = int(pr_info.get("pr_number") or 0)
            sha = str(pr_info.get("head_sha") or "")
            ci_ext = extract_pr_ci_failures(repo, pr_num)
            if ci_ext.get("failures"):
                top_f = ci_ext["failures"][0]
                first_err = (top_f.get("error_lines") or ["check logs"])[0]
                ci_error_digest[pr_key] = {
                    "head_sha": sha, "job": top_f["name"], "step": top_f["failed_step"],
                    "first_error": first_err, "error_lines": (top_f.get("error_lines") or [])[:6],
                }
                if seen_ci_shas.get(pr_key) != sha:
                    seen_ci_shas[pr_key] = sha
                    realtime_alerts.append(
                        f"🔴 **[CI ERROR ROOT-CAUSE]** `{pr_key}` (`{top_f['name']}` -> `{top_f['failed_step'] or 'step'}`): `{first_err[:120]}`"
                    )
                    buttons.append([(f"🔧 Лог CI {pr_key[:20]}", f"/gh ci {pr_key}")])
                    proactive_events.append({
                        "fingerprint": f"ci_fail:{pr_key}:{sha[:10]}", "pr_key": pr_key,
                        "pr_url": pr_info.get("pr_url") or "", "bounty_id": pr_info.get("id") or "",
                        "head_ref": pr_info.get("head_ref") or "", "usd": pr_info.get("usd") or "?",
                        "inbox_path": str(PR_INBOX_DIR / f"{repo.replace('/', '__')}_PR{pr_num}_CI_ERRORS.md"),
                        "reasons": ["CI_FAILED"],
                        "sample_comments": [{"author": "github-actions", "is_bot": True, "location": f" ({top_f['failed_step'] or top_f['name']})", "body": first_err[:200]}],
                    })

    # Also transmit PR deltas detected by github_monitor
    for d in (pr_state.get("last_deltas") or []) if isinstance(pr_state, dict) else []:
        if d not in realtime_alerts:
            realtime_alerts.append(str(d))

    # D. Proactive First-Mover Bounty Scout (auto-studies fresh FAST-WIN $75+ issues and messages operator FIRST!)
    seen_scouts: set[str] = set(str(x) for x in (prev.get("seen_scout_ids") or []))
    if notify_tg:
        try:
            from gh_ci_scout import run_proactive_first_mover_scout

            live_b = _load_json(INCOME_DIR / "live_code_bounties.json", [])
            if isinstance(live_b, list) and live_b:
                run_proactive_first_mover_scout(
                    live_bounties=live_b, seen_scout_ids=seen_scouts, study_fn=study_issue,
                    send_tg_fn=send_telegram_text, notify_tg=True,
                )
        except Exception:
            pass

    rt_payload = {
        "synced_at_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        "ts": time.time(),
        "github_user": self_login,
        "notifications_http": ncode,
        "notifications_last_modified": last_mod,
        "unread_notifications": unread_notifs[:20],
        "ci_error_digest": ci_error_digest,
        "proactive_events": proactive_events[:10],
        "seen_notif_ids": sorted(seen_notif_ids)[-200:],
        "seen_scout_ids": sorted(seen_scouts)[-200:],
        "seen_ci_failure_shas": seen_ci_shas,
        "last_alerts": realtime_alerts[:15],
    }
    _atomic_write_json(RT_INBOX_JSON, rt_payload)

    if notify_tg and realtime_alerts and send_telegram_text is not None:
        buttons.append([("📬 Открыть GitHub Инбокс", "/gh inbox"), ("🔀 Статус PR", "/bounty watch")])
        send_telegram_text(
            "⚡ [GITHUB REAL-TIME RADAR | НОВЫЕ СОБЫТИЯ]\n" + "\n".join(f"• {a}" for a in realtime_alerts[:8]),
            buttons=buttons[:4],
            mirror_source="gh_realtime_inbox",
        )

    if not quiet:
        print_unified_inbox(rt_payload, prs_map, claimed_db if isinstance(claimed_db, dict) else {})
    return 0


def print_unified_inbox(
    rt_payload: dict[str, Any],
    prs_map: dict[str, Any],
    claimed_db: dict[str, Any],
) -> None:
    notifs = rt_payload.get("unread_notifications") or []
    ci_dig = rt_payload.get("ci_error_digest") or {}
    active_claims = [v for v in claimed_db.values() if isinstance(v, dict) and v.get("status") in ("CLAIM_STAGED", "CLAIMED_WATCHING")]

    print(
        f"📬 **[UNIFIED GITHUB REAL-TIME INBOX | @{rt_payload.get('github_user', 'm4rba4s')} | "
        f"{rt_payload.get('synced_at_utc', '?')} (HTTP {rt_payload.get('notifications_http', '?')})]**"
    )
    print(
        f"• **Уведомлений GitHub**: `{len(notifs)}` | **Отслеживаемых заявок (Claims)**: `{len(active_claims)}` | "
        f"**Открытых PR**: `{sum(1 for v in prs_map.values() if isinstance(v, dict) and v.get('state') == 'open')}`"
    )

    if notifs:
        n_lines = [
            f"- [{n.get('reason','?').upper()}] {n.get('repo_ref')} ({n.get('type')}): {n.get('title')} ({n.get('updated_at')})"
            for n in notifs[:10]
        ]
        print("\n🔔 **Непрочитанные уведомления GitHub (`/notifications`):**")
        print(_wrap_untrusted("github_notifications", "\n".join(n_lines)))

    if active_claims:
        print("\n🎯 **Заявленные / отслеживаемые баунти-задачи (`claimed_issues`):**")
        for c in active_claims[:8]:
            asg = "✅ ASSIGNED TO US" if c.get("assigned_to_us") else c.get("status")
            print(f"• `{c.get('repo')}#{c.get('number')}` [{asg}] — {c.get('title')}")

    if ci_dig:
        print("\n🔴 **Точные причины падения CI по открытым PR (`ci_error_digest`):**")
        for pk, cd in ci_dig.items():
            print(f"• `{pk}` (`{cd.get('job')}` -> `{cd.get('step') or 'step'}`):")
            for el in (cd.get("error_lines") or [])[:4]:
                print(f"    `{el}`")

    # Also show open PR review summary
    open_fb = [
        (k, v) for k, v in prs_map.items()
        if isinstance(v, dict) and v.get("state") == "open" and (v.get("recent_feedback") or v.get("mergeable_state") == "dirty")
    ]
    if open_fb:
        fb_lines: list[str] = []
        for pk, v in open_fb[:6]:
            fb_lines.append(f"=== {pk} (rev={v.get('review_state')}, merge={v.get('mergeable_state')}) ===")
            for fb in (v.get("recent_feedback") or [])[-3:]:
                fb_lines.append(f"  * @{fb.get('author')}{fb.get('location','')}: {str(fb.get('body',''))[:180]}")
        print("\n💬 **Свежие ревью и комментарии в PR:**")
        print(_wrap_untrusted("github_pr_reviews", "\n".join(fb_lines)))


def cmd_reply(target: str, body: str, *, send_now: bool = False) -> int:
    repo, num = _parse_ref(target)
    ok_s, why_s = _validate_public_comment_safety(body)
    if not ok_s:
        print(f"⛔ {why_s}")
        return 1
    if not send_now:
        rid = f"rep_{secrets.token_hex(3)}"
        claimed_db = _load_json(CLAIMED_JSON, {})
        if not isinstance(claimed_db, dict):
            claimed_db = {}
        claimed_db[rid] = {
            "claim_id": rid,
            "repo": repo,
            "number": num,
            "url": f"https://github.com/{repo}/issues/{num}",
            "title": f"Reply to {repo}#{num}",
            "protocol": "DIRECT_REPLY",
            "draft_body": body,
            "status": "CLAIM_STAGED",
            "updated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
        }
        _atomic_write_json(CLAIMED_JSON, claimed_db)
        if send_telegram_text is not None:
            send_telegram_text(
                f"💬 [GITHUB REPLY STAGED | {repo}#{num}]\n{body[:700]}",
                buttons=[[("✅ Опубликовать ответ", f"/gh send-claim {rid}"), ("❌ Отмена", f"/gh cancel-claim {rid}")]],
                mirror_source="gh_reply_staged",
            )
        print(f"💬 Ответ для `{repo}#{num}` подготовлен (`{rid}`). Подтверди кнопкой в ТГ или `/gh send-claim {rid}`.")
        return 0

    code, res, _ = _gh_request("POST", f"/repos/{repo}/issues/{num}/comments", body={"body": body}, timeout=15)
    if code not in (200, 201) or not isinstance(res, dict):
        print(f"❌ Ошибка отправки комментария (`HTTP {code}`): `{res}`")
        return 1
    print(f"✅ Комментарий опубликован в `{repo}#{num}`: {res.get('html_url')}")
    return 0


def main() -> int:
    argv = sys.argv[1:]
    if not argv or argv[0].lower() in ("inbox", "status"):
        return sync_realtime_inbox(notify_tg=False, quiet=False)

    sub = argv[0].lower()
    rest = argv[1:]

    if sub == "sync":
        return sync_realtime_inbox(notify_tg="--notify-tg" in rest, quiet="--quiet" in rest)

    if sub in ("study", "analyze", "inspect") and rest:
        target = next((a for a in rest if not a.startswith("-")), "")
        st = study_issue(target, notify_tg="--notify-tg" in rest)
        print(f"🔬 **[DEEP BOUNTY STUDY | `{st['repo']}#{st['number']}`]**")
        print(f"• **Title**: {st['title']}")
        print(f"• **Verdict**: **{st['verdict']}** ({'; '.join(st['reasons'])})")
        print(f"• **Protocol**: `{st['protocol']}` | **Stars**: `{st['stars']}`")
        print(f"• **Competing PRs**: `{st['competing_prs'] or '0'}` | **Human Claims**: `{st['human_claimants'] or '0'}`")
        print(f"• **Pinpointed Source Files**: `{st['src_files'][:6]}`")
        print(f"• **Pinpointed Test Files**: `{st['test_files'][:5]}`")
        print(f"• **Full Dossier (`0600`)**: `{st['dossier_path']}`")
        return 0

    if sub == "claim" and rest:
        ap = argparse.ArgumentParser(prog="gh_smart_bounty.py claim")
        ap.add_argument("target")
        ap.add_argument("--note", default="")
        ap.add_argument("--send", action="store_true")
        ns = ap.parse_args(rest)
        return cmd_claim(ns.target, custom_note=ns.note, send_now=ns.send)

    if sub == "send-claim" and rest:
        return cmd_send_staged_claim(rest[0])

    if sub == "cancel-claim" and rest:
        db = _load_json(CLAIMED_JSON, {})
        if isinstance(db, dict) and rest[0] in db:
            db.pop(rest[0], None)
            _atomic_write_json(CLAIMED_JSON, db)
        print(f"🗑️ Заявка/ответ `{rest[0]}` отменена.")
        return 0

    if sub in ("ci", "ci-logs", "errors") and rest:
        repo, pr_num = _parse_ref(rest[0])
        res = extract_pr_ci_failures(repo, pr_num)
        if not res.get("ok"):
            print(f"❌ Не удалось получить CI для `{repo}#{pr_num}`: {res}")
            return 1
        fails = res.get("failures") or []
        if not fails:
            print(f"🟢 В `{repo}#{pr_num}` (`{res.get('head_sha')}`) нет упавших check-runs!")
            return 0
        print(f"🔴 **[EXACT CI FAILURE LOGS | `{repo}#{pr_num}` | `{res.get('head_sha')}`]**")
        for f in fails:
            print(f"\n### ❌ `{f['name']}` (step: `{f['failed_step'] or 'N/A'}`)\n🔗 {f['url']}")
            if f["error_lines"]:
                print(_wrap_untrusted(f"{repo}#{pr_num}:ci", "\n".join(f["error_lines"])))
        return 0

    if sub == "reply" and rest:
        ap = argparse.ArgumentParser(prog="gh_smart_bounty.py reply")
        ap.add_argument("target")
        ap.add_argument("--body", required=True)
        ap.add_argument("--send", action="store_true")
        ns = ap.parse_args(rest)
        return cmd_reply(ns.target, ns.body, send_now=ns.send)

    print(
        "⚡ **Smart Git & Code-Bounty Intelligence (`/gh` | `gh_smart_bounty.py`):**\n"
        "• `/gh inbox` — единый реалтайм-инбокс GitHub (`/notifications` + заявки + ревью PR + точные ошибки CI)\n"
        "• `/gh study <owner/repo#num | url>` — глубокий разбор задачи, конкурентов и точных файлов в дереве репо\n"
        "• `/gh claim <owner/repo#num | url> [--note \"...\"]` — умная заявка на взятие задачи (`/attempt` / claim с кнопкой аппрува)\n"
        "• `/gh ci <owner/repo#pr_num>` — вытащить точный упавший шаг и строки ошибок компилятора/тестов из GitHub Actions\n"
        "• `/gh reply <owner/repo#num> --body \"...\"` — безопасный ответ в issue/PR с OpSec-фильтром"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
