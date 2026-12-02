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
            return resp.status == 200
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


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="expensify_sniper.py")
    p.add_argument("cmd", nargs="?", default="scan")
    p.add_argument("--notify-tg", action="store_true")
    p.add_argument("--quiet", action="store_true")
    p.add_argument("--max-comments", type=int, default=999)
    ns = p.parse_args(argv)
    try:
        run_sniper(notify_tg=ns.notify_tg, quiet=ns.quiet, max_comments=ns.max_comments)
        return 0
    except Exception as exc:
        if not ns.quiet:
            print(f"⚠️ Ошибка Expensify Sniper: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
