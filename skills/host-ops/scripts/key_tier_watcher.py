#!/usr/bin/env python3
"""
Zero-Token Bi-Directional Gemini Key-Tier Watcher (`key_tier_watcher.py`).

Runs on a 4-hour 0-LLM-token cron fast-path:
- If active_tier == 'free' and a Paid key is configured, sends 1 tiny health probe
  (max_tokens=6) to `gemini-4-neon`.
- The moment Google AI Studio monthly credits refresh or prepaid credits are topped up
  (HTTP 200), automatically flips `active_tier` back to `paid`, mirrors the event to
  `memory/outbound_tg_mirror.jsonl`, and notifies the operator in Telegram!

Usage:
  key_tier_watcher.py [--force] [--notify-tg] [--quiet]
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DATA_DIR = WORKSPACE.parent
SECRETS_FILE = WORKSPACE / ".secrets.env"
ENV_FILE = DATA_DIR.parent / ".env"

for _cand in (
    Path("/home/nanobot/.local/lib/python3.12/site-packages"),
    DATA_DIR.parent / "core",
):
    if _cand.is_dir() and str(_cand) not in sys.path:
        sys.path.insert(0, str(_cand))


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
    cfg_p = DATA_DIR / "config.json"
    if cfg_p.is_file():
        try:
            cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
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
        rows = existing[-11:] + [rec]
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
                _record_tg_mirror("key_tier_watcher", text)
                return True
            return False
    except Exception:
        return False


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="key_tier_watcher.py")
    p.add_argument("--force", action="store_true")
    p.add_argument("--notify-tg", action="store_true")
    p.add_argument("--quiet", action="store_true")
    ns = p.parse_args(argv)

    try:
        from nanobot.providers.key_tier import auto_promote_paid_if_recovered, get_active_tier
    except ImportError:
        from providers.key_tier import auto_promote_paid_if_recovered, get_active_tier  # type: ignore

    cur = get_active_tier()
    if cur == "paid":
        if not ns.quiet:
            print("💳 Active tier is already `PAID` (auto-demote on 402 armed).")
        return 0

    promoted, status = auto_promote_paid_if_recovered(
        force=ns.force,
        min_interval_s=1800.0,
    )
    if promoted:
        msg = (
            "💳 **[AUTO KEY SWITCH | FREE -> PAID]**\n"
            f"• Платный ключ снова ожил: {status}\n"
            "• Дженни автоматически переключилась на **Paid Tier** — `gemini-4-neon` и `gemini-4-carbon` снова разблокированы!\n"
            "• 🛡️ `402 Auto-Shield` остаётся активен: при истощении кредитов Дженни сама безопасно вернётся на Free."
        )
        if ns.notify_tg:
            _send_tg_text(msg)
        if not ns.quiet:
            print(msg)
    else:
        if not ns.quiet:
            print(f"🆓 Active tier remains `FREE` (paid probe: {status}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
