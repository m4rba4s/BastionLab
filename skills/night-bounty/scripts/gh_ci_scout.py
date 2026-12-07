#!/usr/bin/env python3
"""
Exact GitHub Actions CI Failure Extractor & Proactive First-Mover Bounty Scout (`gh_ci_scout.py`).

Companion module to `gh_smart_bounty.py`.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

_ERROR_LINE_RX = re.compile(
    r"(?i)(error(?:\s+TS\d+|\[\w+\]|:)|exception:|traceback|failed|assertionerror|panicked at|FAIL\s+|✕\s+|✖\s+)"
)


def extract_ci_failures_impl(
    repo: str,
    pr_num: int,
    *,
    gh_request_fn: Callable[..., tuple[int, Any, dict[str, str]]],
    sanitize_fn: Callable[[str], str],
    wrap_fn: Callable[[str, str], str],
    write_text_fn: Callable[[Path, str], None],
    pr_inbox_dir: Path,
) -> dict[str, Any]:
    code, pr, _ = gh_request_fn("GET", f"/repos/{repo}/pulls/{pr_num}", timeout=12)
    if code != 200 or not isinstance(pr, dict):
        return {"ok": False, "error": f"HTTP {code}", "failures": []}
    head_sha = str(((pr.get("head") or {}).get("sha")) or "")
    if not head_sha:
        return {"ok": True, "head_sha": "", "failures": []}

    _, cr_data, _ = gh_request_fn("GET", f"/repos/{repo}/commits/{head_sha}/check-runs?per_page=50", timeout=12)
    runs = (cr_data or {}).get("check_runs") if isinstance(cr_data, dict) else []
    failures: list[dict[str, Any]] = []

    for r in runs or []:
        if not isinstance(r, dict):
            continue
        concl = str(r.get("conclusion") or "").lower()
        if concl not in ("failure", "timed_out", "action_required"):
            continue
        job_id = r.get("id")
        name = str(r.get("name") or "check")
        html_url = str(r.get("html_url") or "")
        failed_step = ""
        error_lines: list[str] = []

        if job_id and "actions/runs/" in html_url:
            jc, job_meta, _ = gh_request_fn("GET", f"/repos/{repo}/actions/jobs/{job_id}", timeout=10)
            if jc == 200 and isinstance(job_meta, dict):
                for st in job_meta.get("steps") or []:
                    if isinstance(st, dict) and str(st.get("conclusion") or "").lower() == "failure":
                        failed_step = str(st.get("name") or "")
                        break
            lc, raw_log, _ = gh_request_fn(
                "GET", f"/repos/{repo}/actions/jobs/{job_id}/logs", timeout=12, raw_bytes=True
            )
            if lc == 200 and isinstance(raw_log, (bytes, bytearray)):
                tail_lines = raw_log.decode("utf-8", "ignore").splitlines()[-220:]
                for ln in tail_lines:
                    clean_ln = re.sub(r"^\d{4}-\d{2}-\d{2}T[0-9:.]+Z\s*", "", ln).strip()
                    if _ERROR_LINE_RX.search(clean_ln) and len(error_lines) < 18:
                        error_lines.append(sanitize_fn(clean_ln[:220]))
                if not error_lines and tail_lines:
                    error_lines = [
                        sanitize_fn(re.sub(r"^\d{4}-\d{2}-\d{2}T[0-9:.]+Z\s*", "", x).strip()[:220])
                        for x in tail_lines[-12:]
                        if x.strip()
                    ]

        out_summary = str(((r.get("output") or {}).get("summary")) or ((r.get("output") or {}).get("title")) or "")
        if out_summary and not error_lines:
            error_lines = [sanitize_fn(x[:220]) for x in out_summary.splitlines()[:10] if x.strip()]

        failures.append({
            "job_id": job_id,
            "name": name,
            "conclusion": concl,
            "failed_step": failed_step,
            "url": html_url,
            "error_lines": error_lines,
        })
        if len(failures) >= 4:
            break

    if failures:
        pr_inbox_dir.mkdir(parents=True, exist_ok=True)
        err_doc = pr_inbox_dir / f"{repo.replace('/', '__')}_PR{pr_num}_CI_ERRORS.md"
        doc_parts = [f"# Real-Time CI Error Extraction — `{repo}#{pr_num}` (`{head_sha[:8]}`)"]
        for f in failures:
            doc_parts.append(f"\n## ❌ `{f['name']}` (step: `{f['failed_step'] or 'N/A'}`)\nURL: {f['url']}")
            if f["error_lines"]:
                doc_parts.append(wrap_fn(f"{repo}#{pr_num}:ci_log", "\n".join(f["error_lines"])))
        write_text_fn(err_doc, "\n".join(doc_parts) + "\n")

    return {"ok": True, "head_sha": head_sha[:12], "failures": failures}


def run_proactive_first_mover_scout(
    *,
    live_bounties: list[dict[str, Any]],
    seen_scout_ids: set[str],
    study_fn: Callable[..., dict[str, Any]],
    send_tg_fn: Callable[..., Any] | None,
    notify_tg: bool = True,
) -> list[dict[str, Any]]:
    """
    Auto-study brand-new FAST-WIN $75+ code bounties and proactively message the operator FIRST
    with pinpointed repository files and 1-click Claim / Stage buttons!
    """
    discovered: list[dict[str, Any]] = []
    for b in live_bounties:
        if not isinstance(b, dict):
            continue
        bid = str(b.get("id") or "")
        usd = int(b.get("usd") or 0)
        url = str(b.get("url") or "")
        if not bid or not url or bid in seen_scout_ids or usd < 75:
            continue
        if not b.get("fast_win") and int(b.get("comments") or 99) > 3:
            continue
        seen_scout_ids.add(bid)
        try:
            st = study_fn(url, notify_tg=False)
        except Exception:
            continue
        if not str(st.get("verdict") or "").startswith("🟢 GREEN"):
            continue
        discovered.append({"usd": usd, **st})
        if notify_tg and send_tg_fn is not None:
            ref = f"{st['repo']}#{st['number']}"
            files_txt = ", ".join((st.get("src_files") or [])[:3]) or "см. досье"
            send_tg_fn(
                f"🔥 [FIRST-MOVER BOUNTY SCOUT | ${usd}] {ref}\n"
                f"• Задача: {st['title']}\n"
                f"• Вердикт: {st['verdict']} ({st['protocol']})\n"
                f"• Найдены файлы в репо: {files_txt}\n"
                "👉 Свободная цель без чужих PR — забираем первой?",
                buttons=[
                    [("🎯 Забрать задачу (Claim)", f"/gh claim {ref}"), ("🚀 Стейдж в Worker", f"/bounty stage {url}")],
                    [("🔬 Подробное досье", f"/gh study {ref}")],
                ],
                mirror_source="gh_first_mover_scout",
            )
        if len(discovered) >= 2:
            break
    return discovered
