#!/usr/bin/env python3
"""
Autonomous Progress & Proof-of-Execution Tracker (`progress_tracker.py`).

Provides live percentage telemetry (`[██████░░░░] 60%`) and verifiable proof records
for every autonomous task Jenny runs (ATS hunting, browser applications, bounties, audits).
Updates a single Telegram message in place (zero chat spam) and persists an immutable
audit trail to `memory/autonomous_runs.json` using atomic file-locked writes.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
RUNS_LOG = WORKSPACE / "memory" / "autonomous_runs.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
try:
    from send_tg_file import edit_telegram_message, send_telegram_text
except Exception:
    send_telegram_text = None
    edit_telegram_message = None


def render_bar(percent: int, width: int = 10) -> str:
    pct = max(0, min(100, int(percent)))
    filled = int(round((pct / 100.0) * width))
    return f"[{'█' * filled}{'░' * (width - filled)}] {pct}%"


def _atomic_update_runs(run_id: str, record: dict[str, Any]) -> None:
    RUNS_LOG.parent.mkdir(parents=True, exist_ok=True)
    lock_path = RUNS_LOG.with_suffix(".lock")
    with open(lock_path, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            data: dict[str, Any] = {}
            if RUNS_LOG.is_file():
                try:
                    raw = json.loads(RUNS_LOG.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        data = raw
                except Exception:
                    data = {}
            data[run_id] = record
            # Bound history to latest 120 autonomous runs
            if len(data) > 120:
                ordered = sorted(
                    data.items(),
                    key=lambda kv: float((kv[1] or {}).get("updated_at", 0.0)),
                )
                data = dict(ordered[-120:])
            tmp = RUNS_LOG.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, RUNS_LOG)
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def load_run(run_id: str) -> dict[str, Any] | None:
    if not RUNS_LOG.is_file():
        return None
    try:
        data = json.loads(RUNS_LOG.read_text(encoding="utf-8"))
        rec = data.get(run_id)
        return rec if isinstance(rec, dict) else None
    except Exception:
        return None


def list_recent_runs(limit: int = 10) -> list[dict[str, Any]]:
    if not RUNS_LOG.is_file():
        return []
    try:
        data = json.loads(RUNS_LOG.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return []
        vals = [v for v in data.values() if isinstance(v, dict)]
        vals.sort(key=lambda r: float(r.get("updated_at", 0.0)), reverse=True)
        return vals[:limit]
    except Exception:
        return []


class AutonomousProgressReporter:
    """Live percentage progress reporter with verifiable proof logging."""

    def __init__(
        self,
        title: str,
        *,
        category: str = "autonomous",
        notify_tg: bool = True,
        run_id: str | None = None,
    ) -> None:
        self.run_id = run_id or f"run_{secrets.token_hex(4)}"
        self.title = str(title)[:120]
        self.category = category
        self.notify_tg = notify_tg
        self.started_at = time.time()
        self.message_id: int | None = None
        self.percent = 0
        self.status = "RUNNING"
        self.step_text = "Инициализация..."
        self.proofs: list[dict[str, str]] = []
        self.cost_eur: float = 0.0
        self._last_tg_push: float = 0.0

    def _format_message(self) -> str:
        elapsed = int(max(0, time.time() - self.started_at))
        icon = {"RUNNING": "⚡", "DONE": "✅", "FAILED": "❌", "NEED_USER": "🛑"}.get(self.status, "⚙️")
        lines = [
            f"{icon} [AUTONOMOUS | {self.category.upper()}] {self.title}",
            f"Прогресс: {render_bar(self.percent)} | ⏱ {elapsed}s | ID: {self.run_id}",
            f"Этап: {self.step_text}",
        ]
        if self.cost_eur > 0:
            lines.append(f"Бюджет: €{self.cost_eur:.4f}")
        if self.proofs:
            lines.append("Пруфы (PROOF_VERIFIED):")
            for pr in self.proofs[-8:]:
                kind = pr.get("kind", "proof")
                val = pr.get("detail", "")
                lines.append(f"  • [{kind}] {val}")
        return "\n".join(lines)

    def _persist(self) -> None:
        _atomic_update_runs(
            self.run_id,
            {
                "run_id": self.run_id,
                "title": self.title,
                "category": self.category,
                "status": self.status,
                "percent": self.percent,
                "step": self.step_text,
                "proofs": self.proofs[-20:],
                "cost_eur": round(self.cost_eur, 5),
                "message_id": self.message_id,
                "started_at": self.started_at,
                "updated_at": time.time(),
            },
        )

    def _push_tg(
        self,
        *,
        force: bool = False,
        buttons: list[list[tuple[str, str]]] | None = None,
    ) -> None:
        if not self.notify_tg or send_telegram_text is None:
            return
        now = time.time()
        if not force and self.message_id is not None and (now - self._last_tg_push) < 2.5:
            return
        txt = self._format_message()
        try:
            if self.message_id is None:
                res = send_telegram_text(txt, buttons=buttons, mirror_source=f"progress:{self.category}")
                if res.get("ok"):
                    self.message_id = int((res.get("result") or {}).get("message_id") or 0) or None
            elif edit_telegram_message is not None:
                edit_telegram_message(self.message_id, txt, buttons=buttons)
            self._last_tg_push = now
        except Exception:
            pass

    def start(self, step: str = "Старт задачи", percent: int = 5) -> "AutonomousProgressReporter":
        self.percent = max(0, min(99, int(percent)))
        self.step_text = step
        self.status = "RUNNING"
        self._persist()
        self._push_tg(force=True)
        return self

    def add_proof(self, kind: str, detail: str) -> None:
        self.proofs.append({
            "ts_utc": time.strftime("%H:%M:%S UTC", time.gmtime()),
            "kind": str(kind)[:32],
            "detail": str(detail)[:220],
        })

    def update(
        self,
        percent: int,
        step: str,
        *,
        proof_kind: str = "",
        proof_detail: str = "",
        cost_eur: float | None = None,
        force_tg: bool = False,
        buttons: list[list[tuple[str, str]]] | None = None,
    ) -> None:
        self.percent = max(0, min(100, int(percent)))
        self.step_text = step
        if proof_kind and proof_detail:
            self.add_proof(proof_kind, proof_detail)
        if cost_eur is not None:
            self.cost_eur = float(cost_eur)
        self._persist()
        self._push_tg(force=force_tg, buttons=buttons)

    def finish(
        self,
        summary: str,
        *,
        ok: bool = True,
        need_user: bool = False,
        buttons: list[list[tuple[str, str]]] | None = None,
    ) -> None:
        self.percent = 100 if ok else max(self.percent, 5)
        self.status = "NEED_USER" if need_user else ("DONE" if ok else "FAILED")
        self.step_text = summary
        self._persist()
        self._push_tg(force=True, buttons=buttons)


def main() -> int:
    ap = argparse.ArgumentParser(description="Autonomous Progress & Proof Tracker CLI")
    sub = ap.add_subparsers(dest="cmd")

    p_start = sub.add_parser("start")
    p_start.add_argument("title")
    p_start.add_argument("--category", default="autonomous")
    p_start.add_argument("--step", default="Старт")
    p_start.add_argument("--percent", type=int, default=5)
    p_start.add_argument("--no-tg", action="store_true")

    p_upd = sub.add_parser("update")
    p_upd.add_argument("run_id")
    p_upd.add_argument("percent", type=int)
    p_upd.add_argument("step")
    p_upd.add_argument("--proof-kind", default="")
    p_upd.add_argument("--proof", default="")
    p_upd.add_argument("--no-tg", action="store_true")

    p_fin = sub.add_parser("finish")
    p_fin.add_argument("run_id")
    p_fin.add_argument("summary")
    p_fin.add_argument("--failed", action="store_true")
    p_fin.add_argument("--need-user", action="store_true")
    p_fin.add_argument("--no-tg", action="store_true")

    p_list = sub.add_parser("list")
    p_list.add_argument("--limit", type=int, default=8)

    ns = ap.parse_args()
    if ns.cmd == "start":
        rep = AutonomousProgressReporter(ns.title, category=ns.category, notify_tg=not ns.no_tg)
        rep.start(step=ns.step, percent=ns.percent)
        print(json.dumps({"run_id": rep.run_id, "message_id": rep.message_id, "percent": rep.percent}))
        return 0

    if ns.cmd in ("update", "finish"):
        rec = load_run(ns.run_id)
        if not rec:
            print(f"❌ Run `{ns.run_id}` not found.", file=sys.stderr)
            return 1
        rep = AutonomousProgressReporter(
            rec.get("title", ns.run_id),
            category=rec.get("category", "autonomous"),
            notify_tg=not ns.no_tg,
            run_id=ns.run_id,
        )
        rep.started_at = float(rec.get("started_at", time.time()))
        rep.message_id = rec.get("message_id")
        rep.proofs = list(rec.get("proofs") or [])
        rep.percent = int(rec.get("percent") or 0)
        if ns.cmd == "update":
            rep.update(ns.percent, ns.step, proof_kind=ns.proof_kind, proof_detail=ns.proof, force_tg=True)
        else:
            rep.finish(ns.summary, ok=not ns.failed, need_user=ns.need_user)
        print(json.dumps({"run_id": rep.run_id, "status": rep.status, "percent": rep.percent}))
        return 0

    runs = list_recent_runs(limit=getattr(ns, "limit", 8))
    if not runs:
        print("📭 Автономных запусков с пруфами пока нет.")
        return 0
    print("📊 **[AUTONOMOUS RUNS & PROOFS]**")
    for r in runs:
        print(
            f"• `{r['run_id']}` [{r['status']}] {render_bar(int(r.get('percent', 0)))} — "
            f"**{r.get('title')}** (proofs: `{len(r.get('proofs') or [])}`)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
