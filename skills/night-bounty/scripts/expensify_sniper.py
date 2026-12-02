#!/usr/bin/env python3
"""
Zero-Token Expensify/App Paid Bounty Sniper (`expensify_sniper.py` -> `/bounty expensify`).

Uses GitHub Core REST API (0 Search API quota, 0 LLM tokens) to catch fresh, unassigned
`$250-$1,000+` `External` / `Help Wanted` issues on `Expensify/App` while comment counts
are still low (early proposal advantage!).

Subcommands:
  expensify_sniper.py scan [--max-comments 15] [--notify-tg] [--quiet]
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"
ENV_FILE = WORKSPACE.parents[1] / ".env"
STATE_JSON = WORKSPACE / "income" / "expensify_sniper_state.json"

_USD_RX = re.compile(r"\$\s?([0-9]{2,5}(?:,[0-9]{3})?)")
_SKIP_LABELS = frozenset({
    "reviewing",
    "awaiting payment",
    "blocked",
    "hold",
    "duplicate",
    "invalid",
    "wontfix",
    "won't fix",
    "internal",
})
_DEFAULT_FRESH_COMMENT_CAP = 10
_DEFAULT_FRESH_AGE_HOURS = 72.0


def _read_env_key(key: str) -> str:
    val = os.environ.get(key, "").strip()
    if val:
        return val
    for fp in (SECRETS_FILE, ENV_FILE):
        if fp.is_file():
            for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith(f"{key}="):
                    v = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if v:
                        return v
    return ""


def _resolve_tg_chat_id() -> str:
    cid = _read_env_key("TELEGRAM_USER_ID")
    if cid:
        return cid
    cfg_path = WORKSPACE.parent / "config.json"
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            allow = (cfg.get("channels") or {}).get("telegram", {}).get("allowFrom") or []
            if allow and isinstance(allow[0], str):
                return allow[0].split("|", 1)[0].strip()
        except Exception:
            pass
    return ""


def _record_tg_mirror(source: str, text: str) -> None:
    try:
        mpath = WORKSPACE / "memory" / "outbound_tg_mirror.jsonl"
        mpath.parent.mkdir(parents=True, exist_ok=True)
        existing = mpath.read_text(encoding="utf-8", errors="ignore").splitlines() if mpath.is_file() else []
        rec = json.dumps(
            {
                "ts": time.time(),
                "ts_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                "source": source,
                "text": (text or "")[:1200],
            },
            ensure_ascii=False,
        )
        rows = (existing[-11:] + [rec])
        fd, tmp = tempfile.mkstemp(dir=str(mpath.parent), prefix=".tgm_", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, mpath)
    except Exception:
        pass


def _send_tg_text(text: str) -> bool:
    tg_tok = _read_env_key("TELEGRAM_BOT_TOKEN")
    chat_id = _resolve_tg_chat_id()
    if not tg_tok or not chat_id:
        return False
    payload = urllib.parse.urlencode({"chat_id": chat_id, "text": text[:3950]}).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{tg_tok}/sendMessage",
        data=payload,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status == 200:
                _record_tg_mirror("expensify_sniper", text)
                return True
            return False
    except Exception:
        return False


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".expsnp_", suffix=".tmp")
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


def _load_state() -> dict[str, Any]:
    if STATE_JSON.is_file():
        try:
            d = json.loads(STATE_JSON.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
        except Exception:
            pass
    return {"alerted_issues": [], "last_scan_utc": "", "latest": []}


def filter_expensify_issues(
    raw_items: list[dict[str, Any]],
    *,
    now_dt: datetime.datetime | None = None,
) -> list[dict[str, Any]]:
    """Pure, deterministic filter & winnability scorer for live Expensify/App External/Help Wanted issues.

    Live Expensify workflow note:
    - Fresh Upwork bounties receive label `External` (and sometimes `Help Wanted` later).
    - Every `External` issue is auto-assigned 1-2 triagers (BugZero / Contributor-Plus reviewer).
    - Once a contributor's proposal is accepted and a PR is underway, Expensify adds `Reviewing`
      (and/or assigns a 3rd person: the hired contributor).
    """
    now = now_dt or datetime.datetime.now(datetime.timezone.utc)
    seen_nums: set[int] = set()
    out: list[dict[str, Any]] = []
    for it in raw_items or []:
        if not isinstance(it, dict):
            continue
        if it.get("pull_request"):
            continue
        num = int(it.get("number") or 0)
        if not num or num in seen_nums:
            continue
        # 1-2 assignees = Expensify C+ / BugZero triager; >=3 usually means contributor hired
        assignees = it.get("assignees") or ([] if not it.get("assignee") else [it["assignee"]])
        if len(assignees) >= 3:
            continue

        lbls = [str(l.get("name") or "") for l in (it.get("labels") or []) if isinstance(l, dict)]
        low_lbls = {l.strip().lower() for l in lbls}
        if low_lbls & _SKIP_LABELS:
            continue
        if not (low_lbls & {"external", "help wanted"}):
            continue

        title = str(it.get("title") or "")
        m_usd = _USD_RX.search(title)
        usd = int(m_usd.group(1).replace(",", "")) if m_usd else 0
        if usd < 50:
            continue

        seen_nums.add(num)
        cmts = int(it.get("comments") or 0)
        created_str = str(it.get("created_at") or "")
        try:
            cdt = datetime.datetime.fromisoformat(created_str.replace("Z", "+00:00"))
            age_h = round(max(0.0, (now - cdt).total_seconds() / 3600.0), 1)
        except Exception:
            age_h = 999.0

        fresh_winnable = cmts <= _DEFAULT_FRESH_COMMENT_CAP and age_h <= _DEFAULT_FRESH_AGE_HOURS
        out.append({
            "number": num,
            "usd": usd,
            "comments": cmts,
            "age_hours": age_h,
            "created_at": created_str[:16].replace("T", " "),
            "title": title[:110],
            "url": str(it.get("html_url") or ""),
            "labels": lbls,
            "assignees": [str(a.get("login") or "") for a in assignees if isinstance(a, dict)],
            "fresh_winnable": fresh_winnable,
        })

    # Prioritize low-competition fresh issues first, then fewest comments, then highest payout
    out.sort(key=lambda r: (r["fresh_winnable"], r["comments"] <= 15, -r["comments"], r["usd"]), reverse=True)
    return out


def fetch_expensify_raw(token: str, per_page: int = 25) -> list[dict[str, Any]]:
    headers = {
        "User-Agent": "BastionLab-ExpensifySniper/1.0",
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    combined: list[dict[str, Any]] = []
    # 2 Core REST API calls (0 Search API quota): fresh `External` + `Help Wanted`
    for label in ("External", "Help Wanted"):
        url = (
            "https://api.github.com/repos/Expensify/App/issues"
            f"?state=open&labels={urllib.parse.quote(label)}&sort=created&direction=desc&per_page={per_page}"
        )
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", "ignore"))
            if isinstance(data, list):
                combined.extend(data)
    return combined


def run_sniper(*, notify_tg: bool = False, quiet: bool = False, max_comments: int = 999) -> list[dict[str, Any]]:
    token = _read_env_key("GITHUB_TOKEN")
    raw = fetch_expensify_raw(token)
    ranked = filter_expensify_issues(raw)
    if max_comments < 999:
        ranked = [r for r in ranked if r["comments"] <= max_comments]

    state = _load_state()
    alerted = set(int(x) for x in (state.get("alerted_issues") or []) if str(x).isdigit())
    new_snipes = [r for r in ranked if r["fresh_winnable"] and r["number"] not in alerted]

    if notify_tg and new_snipes:
        lines = ["🎯 **[EXPENSIFY BOUNTY SNIPER | СВЕЖИЙ УЛОВ ($125–$1,000+)]**"]
        for r in new_snipes[:5]:
            lines.append(
                f"• **`${r['usd']}`** | `Expensify/App#{r['number']}` "
                f"(💬 `{r['comments']}`, ⏱ `{r['age_hours']}h`)\n"
                f"  {r['title']}\n  {r['url']}"
            )
        lines.append("\n💡 Первые 3–4 коммента обычно боты — успей подать root-cause proposal! `/bounty expensify`")
        if _send_tg_text("\n".join(lines)):
            for r in new_snipes:
                alerted.add(r["number"])

    state["alerted_issues"] = sorted(alerted)[-200:]
    state["last_scan_utc"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    state["latest"] = ranked[:15]
    _atomic_write_json(STATE_JSON, state)

    if not quiet:
        fresh_cnt = sum(1 for r in ranked if r["fresh_winnable"])
        print(
            f"🎯 **[EXPENSIFY/APP BOUNTY SNIPER | {len(ranked)} OPEN PAID | "
            f"СВЕЖИХ (≤{_DEFAULT_FRESH_COMMENT_CAP} комм.): `{fresh_cnt}`]**"
        )
        for idx, r in enumerate(ranked[:12], 1):
            if r["fresh_winnable"] and r["comments"] <= 6:
                badge = "🔥 ZERO-CROWD"
            elif r["fresh_winnable"]:
                badge = "⚡ FRESH"
            else:
                badge = "⏳ CROWDED"
            print(
                f"{idx}. {badge} **`${r['usd']}`** | `Expensify/App#{r['number']}` "
                f"(💬 `{r['comments']}`, ⏱ `{r['age_hours']}h`)\n"
                f"   📌 {r['title']}\n"
                f"   🔗 `{r['url']}`"
            )
        if not ranked:
            print("📭 Сейчас нет открытых `$125+` External/Help Wanted задач по фильтру.")
        else:
            print("\n💡 Первые 3–4 коммента в Expensify обычно боты (Upwork/C+/MelvinBot). Снайпер работает сам каждые 20 мин за `0` токенов!")

    return ranked


_EXPENSIFY_BOTS = frozenset({
    "applause-bot[bot]",
    "expensify-chore-bot[bot]",
    "melvin-bot[bot]",
    "melvinbot",
    "github-actions[bot]",
    "dependabot[bot]",
})
_UPWORK_URL_RX = re.compile(r"https://www\.upwork\.com/jobs/[A-Za-z0-9_~-]+")
_CPLUS_ASSIGN_RX = re.compile(r"Contributor-plus team member[^@\n]*@([A-Za-z0-9_-]+)", re.IGNORECASE)
_PROPOSAL_HDR_RX = re.compile(r"(?:^|\n)#{1,4}\s*proposal\b", re.IGNORECASE)
_LINKED_PR_RX = re.compile(r"https://github\.com/Expensify/App/pull/(\d+)", re.IGNORECASE)


def _wrap_untrusted_doc(label: str, text: str, max_chars: int = 1600) -> str:
    safe = (text or "").replace("<untrusted_github_doc", "&lt;untrusted_github_doc").replace(
        "</untrusted_github_doc>", "&lt;/untrusted_github_doc&gt;"
    )
    return f'<untrusted_github_doc source="{label}">\n{safe[:max_chars]}\n</untrusted_github_doc>'


def summarize_expensify_brief(
    issue: dict[str, Any],
    comments: list[dict[str, Any]],
) -> dict[str, Any]:
    """Pure, zero-token extractor for Expensify/App proposal intelligence (separates bot noise from human proposals)."""
    num = int(issue.get("number") or 0)
    title = str(issue.get("title") or "")
    m_usd = _USD_RX.search(title)
    usd = int(m_usd.group(1).replace(",", "")) if m_usd else 0
    labels = [str(l.get("name") or "") for l in (issue.get("labels") or []) if isinstance(l, dict)]
    assignees = [str(a.get("login") or "") for a in (issue.get("assignees") or []) if isinstance(a, dict)]

    upwork_url = ""
    cplus_reviewer = ""
    melvin_notes = ""
    human_comments: list[dict[str, str]] = []
    human_proposals = 0
    linked_prs: list[str] = []

    for c in comments or []:
        if not isinstance(c, dict):
            continue
        user = str((c.get("user") or {}).get("login") or "")
        low_u = user.lower()
        body = str(c.get("body") or "")
        if not upwork_url:
            m_up = _UPWORK_URL_RX.search(body)
            if m_up:
                upwork_url = m_up.group(0)
        if not cplus_reviewer:
            m_cp = _CPLUS_ASSIGN_RX.search(body)
            if m_cp:
                cplus_reviewer = "@" + m_cp.group(1)
        if low_u in ("melvinbot", "melvin-bot[bot]") and ("analysis" in body.lower() or "cause" in body.lower()):
            melvin_notes = body[:1200]
            continue
        if low_u in _EXPENSIFY_BOTS or low_u.endswith("[bot]"):
            continue
        for pr_num in _LINKED_PR_RX.findall(body):
            tag = f"#{pr_num}"
            if tag not in linked_prs:
                linked_prs.append(tag)
        is_prop = bool(_PROPOSAL_HDR_RX.search(body))
        if is_prop:
            human_proposals += 1
        human_comments.append({
            "author": user,
            "is_proposal": "yes" if is_prop else "no",
            "excerpt": body.strip()[:400],
        })

    return {
        "number": num,
        "usd": usd,
        "title": title,
        "url": str(issue.get("html_url") or f"https://github.com/Expensify/App/issues/{num}"),
        "labels": labels,
        "assignees": assignees,
        "cplus_reviewer": cplus_reviewer or (("@" + assignees[0]) if assignees else "unknown"),
        "upwork_url": upwork_url,
        "total_comments": len(comments or []),
        "human_comments": human_comments,
        "human_proposals": human_proposals,
        "linked_prs": linked_prs,
        "melvin_notes": melvin_notes,
        "body": str(issue.get("body") or "")[:1800],
    }


def run_brief(issue_ref: str) -> int:
    m_num = re.search(r"(\d{4,7})", str(issue_ref or ""))
    if not m_num:
        print("❌ Укажи номер задачи Expensify/App, например: `/bounty expensify brief 108581`")
        return 1
    num = int(m_num.group(1))
    token = _read_env_key("GITHUB_TOKEN")
    headers = {
        "User-Agent": "BastionLab-ExpensifySniper/1.0",
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    with urllib.request.urlopen(
        urllib.request.Request(f"https://api.github.com/repos/Expensify/App/issues/{num}", headers=headers),
        timeout=15,
    ) as r1:
        issue = json.loads(r1.read(2 * 1024 * 1024).decode("utf-8", "ignore"))
    with urllib.request.urlopen(
        urllib.request.Request(
            f"https://api.github.com/repos/Expensify/App/issues/{num}/comments?per_page=30",
            headers=headers,
        ),
        timeout=15,
    ) as r2:
        comments = json.loads(r2.read(2 * 1024 * 1024).decode("utf-8", "ignore"))

    b = summarize_expensify_brief(issue, comments if isinstance(comments, list) else [])
    if b["linked_prs"]:
        verdict = f"⚠️ PR УЖЕ ПРИВЯЗАН ({', '.join(b['linked_prs'])}) — СКИП!"
    elif b["human_proposals"] == 0:
        verdict = "🔥 GREEN LIGHT (0 чужих proposals!)"
    elif b["human_proposals"] <= 2:
        verdict = f"⚡ WINNABLE ({b['human_proposals']} proposal)"
    else:
        verdict = f"⏳ CROWDED ({b['human_proposals']} proposals)"
    print(f"🎯 **[EXPENSIFY PROPOSAL BRIEF | `Expensify/App#{b['number']}` | `${b['usd']}`]**")
    print(f"• **Статус конкуренции:** {verdict} (всего комментов: `{b['total_comments']}`, людей: `{len(b['human_comments'])}`)")
    print(f"• **C+ ревьюер:** `{b['cplus_reviewer']}` | **Лейблы:** `{', '.join(b['labels'])}`")
    if b["upwork_url"]:
        print(f"• **Upwork Job:** `{b['upwork_url']}`")
    print(f"• **GitHub:** `{b['url']}`\n")
    print(_wrap_untrusted_doc(f"Expensify/App#{b['number']}:body", b["body"], max_chars=1400))
    if b["melvin_notes"]:
        print("\n" + _wrap_untrusted_doc(f"Expensify/App#{b['number']}:melvin_clues", b["melvin_notes"], max_chars=900))
    if b["human_comments"]:
        joined = "\n---\n".join(
            f"@{hc['author']} (proposal={hc['is_proposal']}): {hc['excerpt']}" for hc in b["human_comments"][:5]
        )
        print("\n" + _wrap_untrusted_doc(f"Expensify/App#{b['number']}:human_comments", joined, max_chars=1200))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="expensify_sniper.py")
    p.add_argument("cmd", nargs="?", default="scan")
    p.add_argument("target", nargs="?", default="")
    p.add_argument("--notify-tg", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--max-comments", type=int, default=999)
    ns = p.parse_args(argv)
    try:
        cmd = ns.cmd.lower()
        if cmd == "brief":
            return run_brief(ns.target)
        if cmd.isdigit():
            return run_brief(cmd)
        run_sniper(notify_tg=ns.notify_tg, quiet=ns.quiet, max_comments=ns.max_comments)
        return 0
    except Exception as exc:
        if not ns.quiet:
            print(f"⚠️ Ошибка Expensify Sniper: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
