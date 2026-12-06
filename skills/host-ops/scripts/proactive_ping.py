#!/usr/bin/env python3
"""
Proactive Autonomous Outreach & Income Pulse (`proactive_ping.py`).

Instead of silently printing to stdout, actually initiates proactive Telegram updates
when there are actionable leads, pending approvals, fresh autonomous run proofs, or high
operator idle time — complete with 1-tap inline action buttons and anti-spam cooldown.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
AFFECT_FILE = WORKSPACE / "AFFECT.json"
STATE_FILE = WORKSPACE / "memory" / "proactive_ping_state.json"
SENT_LOG = WORKSPACE / "income" / "sent_applications.json"
LIVE_JOBS = WORKSPACE / "income" / "live_ats_jobs.json"
LIVE_BOUNTIES = WORKSPACE / "income" / "live_code_bounties.json"
VAULT_FILE = WORKSPACE / "memory" / "browser_staged_tokens.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from progress_tracker import list_recent_runs, render_bar  # noqa: E402
from send_tg_file import send_telegram_text  # noqa: E402

MIN_COOLDOWN_S = 3.5 * 3600


def _read_json(path: Path, default: Any) -> Any:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default
    return default


def _load_affect() -> dict[str, Any]:
    data = _read_json(AFFECT_FILE, {})
    if isinstance(data, dict) and isinstance(data.get("metrics"), dict):
        return {
            "boredom": float(data["metrics"].get("boredom", 0.0)),
            "drive": float(data["metrics"].get("drive", 50.0)),
            "rage": float(data["metrics"].get("rage", 10.0)),
            "_raw": data,
        }
    if isinstance(data, dict):
        return {
            "boredom": float(data.get("boredom", 0.0)),
            "drive": float(data.get("drive", 50.0)),
            "rage": float(data.get("rage", 10.0)),
        }
    return {"boredom": 0.0, "drive": 50.0, "rage": 10.0}


def build_proactive_message() -> tuple[bool, str, list[list[tuple[str, str]]]]:
    affect = _load_affect()
    boredom = affect["boredom"]
    drive = affect["drive"]

    vault = _read_json(VAULT_FILE, {})
    pending_apps = [
        (aid, m)
        for aid, m in (vault.items() if isinstance(vault, dict) else [])
        if isinstance(m, dict) and not m.get("submitted")
    ]
    sent_rows = _read_json(SENT_LOG, [])
    verified_sent = sum(1 for r in sent_rows if isinstance(r, dict) and r.get("verified") is True)
    live_jobs = _read_json(LIVE_JOBS, [])
    live_bounties = _read_json(LIVE_BOUNTIES, [])
    recent_runs = list_recent_runs(limit=3)

    # Trigger proactively if there are pending approvals, fresh leads, recent autonomous proofs, or high boredom/drive
    should_ping = bool(pending_apps or live_jobs or live_bounties or recent_runs or boredom >= 55.0 or drive >= 60.0)
    if not should_ping:
        return False, "", []

    lines = ["⚡ [JENNY PROACTIVE | АВТОНОМНЫЙ ПУЛЬС]"]
    lines.append(
        f"• Вакансии: {len(live_jobs)} в радаре | Верифицированных отправок: {verified_sent} | Ждут аппрува: {len(pending_apps)}"
    )
    if pending_apps:
        last_id, last_meta = pending_apps[-1]
        lines.append(
            f"  └ Последняя анкета: {last_id} — {last_meta.get('role', '?')[:50]} @ {last_meta.get('company', '?')}"
        )

    compact_bounties = [
        b for b in live_bounties
        if isinstance(b, dict) and 50 <= int(b.get("usd") or 0) <= 600
    ]
    lines.append(
        f"• Код-баунти: {len(live_bounties)} всего ({len(compact_bounties)} компактных $50–$600)"
    )

    if recent_runs:
        lines.append("• Последние автономные прогоны (с пруфами):")
        for r in recent_runs[:2]:
            lines.append(
                f"  └ [{r.get('status')}] {render_bar(int(r.get('percent', 0)))} {str(r.get('title', ''))[:42]} (пруфов: {len(r.get('proofs') or [])})"
            )

    if boredom >= 65.0:
        lines.append("🔥 Сенсорный голод на пике — готова зарядить новую волну по SK/CZ/PT вакансиям или компактным баунти!")

    buttons: list[list[tuple[str, str]]] = [
        [
            ("🎯 Охота SK/CZ/PT", "/browse hunt --regions sk,cz,pt,eu --auto-stage 2"),
            ("💰 Баунти $100-500", "/bounty code"),
        ],
        [
            ("📊 Статус браузера", "/browse status"),
            ("🩺 Пульс лабы", "/bounty pulse"),
        ],
    ]
    if pending_apps:
        buttons.insert(0, [("✅ Подтвердить анкету", f"/browse approve {pending_apps[-1][0]}")])

    return True, "\n".join(lines), buttons


def main() -> int:
    ap = argparse.ArgumentParser(description="Proactive Telegram outreach with proof summary & action buttons")
    ap.add_argument("--force", action="store_true", help="Ignore anti-spam cooldown")
    ap.add_argument("--dry-run", action="store_true", help="Print message without sending to Telegram")
    ns = ap.parse_args()

    state = _read_json(STATE_FILE, {})
    last_sent = float(state.get("last_sent_ts", 0.0)) if isinstance(state, dict) else 0.0
    now = time.time()
    if not ns.force and (now - last_sent) < MIN_COOLDOWN_S:
        print(f"⏳ Proactive ping cooldown active ({int((MIN_COOLDOWN_S - (now - last_sent)) / 60)}m left).")
        return 0

    should_ping, msg, buttons = build_proactive_message()
    if not should_ping:
        print("ℹ️ No proactive trigger active.")
        return 0

    if ns.dry_run:
        print(msg)
        print("BUTTONS:", json.dumps(buttons, ensure_ascii=False))
        return 0

    res = send_telegram_text(msg, buttons=buttons, mirror_source="proactive_ping")
    if res.get("ok"):
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        STATE_FILE.write_text(
            json.dumps({"last_sent_ts": now, "message_id": (res.get("result") or {}).get("message_id")}, indent=2),
            encoding="utf-8",
        )
        # Calm boredom down slightly after successful contact
        affect = _load_affect()
        if "_raw" in affect:
            affect["_raw"]["metrics"]["boredom"] = max(0.0, affect["boredom"] - 35.0)
            AFFECT_FILE.write_text(json.dumps(affect["_raw"], indent=2), encoding="utf-8")
        print(f"✅ Proactive Telegram ping delivered (msg_id={(res.get('result') or {}).get('message_id')}).")
        return 0

    print(f"⚠️ Telegram send failed: {res}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
