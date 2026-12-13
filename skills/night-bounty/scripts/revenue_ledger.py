#!/usr/bin/env python3
"""
Unit-Economics & Revenue Pipeline Ledger (`revenue_ledger.py` -> `/roi`, `/bounty roi`).

Zero-token SQLite (`0600`) financial telemetry stored directly inside the existing
`memory/semantic_memory.db` (zero extra databases, zero extra containers):
  - Tracks every lead across `OSS_BOUNTY`, `MICRO_AUDIT`, and `AUDIT_CONTEST`
  - Strict status FSM: `DISCOVERED | STAGED | POC_VERIFIED | SUBMITTED | PAID | REJECTED | DROPPED`
  - Tracks `payout_rail`, `ev_score`, `expected_usd`, `realized_usd`, `llm_cost_usd`, `sandbox_sec`, `evidence_ref`
  - Generates 7d / 30d ROI breakdown (win-rate, net profit, avg payout cycle, zero-conversion channel demotion alerts)
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DEFAULT_DB_PATH = WORKSPACE / "memory" / "semantic_memory.db"
SUBMITTED_JSON = WORKSPACE / "income" / "submitted_bounties.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from payout_ev_gate import VALID_RAILS, classify_payout_rail, load_payout_config  # noqa: E402

VALID_CHANNELS: frozenset[str] = frozenset({"OSS_BOUNTY", "MICRO_AUDIT", "AUDIT_CONTEST"})
VALID_STATUSES: frozenset[str] = frozenset({
    "DISCOVERED",
    "STAGED",
    "POC_VERIFIED",
    "SUBMITTED",
    "PAID",
    "REJECTED",
    "DROPPED",
})
TERMINAL_STATUSES: frozenset[str] = frozenset({"PAID", "REJECTED", "DROPPED"})

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS revenue_pipeline (
    lead_id        TEXT PRIMARY KEY,
    channel        TEXT NOT NULL CHECK (channel IN ('OSS_BOUNTY', 'MICRO_AUDIT', 'AUDIT_CONTEST')),
    payout_rail    TEXT NOT NULL CHECK (payout_rail IN (
                       'DIRECT_CRYPTO', 'ALGORA', 'OPIRE', 'POLAR',
                       'DIRECT_STRIPE', 'UPWORK_GATED', 'UNKNOWN'
                   )),
    ev_score       INTEGER NOT NULL DEFAULT 0 CHECK (ev_score BETWEEN 0 AND 100),
    status         TEXT NOT NULL CHECK (status IN (
                       'DISCOVERED', 'STAGED', 'POC_VERIFIED',
                       'SUBMITTED', 'PAID', 'REJECTED', 'DROPPED'
                   )),
    title          TEXT NOT NULL DEFAULT '',
    url            TEXT NOT NULL DEFAULT '',
    expected_usd   REAL NOT NULL DEFAULT 0.0,
    realized_usd   REAL NOT NULL DEFAULT 0.0,
    llm_cost_usd   REAL NOT NULL DEFAULT 0.0,
    sandbox_sec    REAL NOT NULL DEFAULT 0.0,
    evidence_ref   TEXT NOT NULL DEFAULT '',
    drop_reason    TEXT NOT NULL DEFAULT '',
    created_at     REAL NOT NULL,
    updated_at     REAL NOT NULL,
    closed_at      REAL
);

CREATE INDEX IF NOT EXISTS idx_rev_channel_status ON revenue_pipeline(channel, status);
CREATE INDEX IF NOT EXISTS idx_rev_created_at     ON revenue_pipeline(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rev_rail_ev        ON revenue_pipeline(payout_rail, ev_score DESC);
"""


def _ensure_0600(db_path: Path) -> None:
    try:
        if db_path.is_file():
            os.chmod(db_path, 0o600)
    except OSError:
        pass


class RevenueLedger:
    """Thread-safe, fail-closed SQLite ledger inside existing `semantic_memory.db` (0600)."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or DEFAULT_DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()
        _ensure_0600(self.db_path)

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> RevenueLedger:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def upsert_lead(
        self,
        *,
        lead_id: str,
        channel: str,
        payout_rail: str,
        ev_score: int = 0,
        status: str = "DISCOVERED",
        title: str = "",
        url: str = "",
        expected_usd: float = 0.0,
        realized_usd: float = 0.0,
        llm_cost_usd: float = 0.0,
        sandbox_sec: float = 0.0,
        evidence_ref: str = "",
        drop_reason: str = "",
        created_at: float | None = None,
    ) -> dict[str, Any]:
        lid = (lead_id or "").strip()
        if not lid:
            raise ValueError("lead_id must be non-empty")
        ch = (channel or "").strip().upper()
        if ch not in VALID_CHANNELS:
            raise ValueError(f"Invalid channel {channel!r}; expected one of {sorted(VALID_CHANNELS)}")
        rail = (payout_rail or "UNKNOWN").strip().upper()
        if rail not in VALID_RAILS:
            raise ValueError(f"Invalid payout_rail {payout_rail!r}; expected one of {sorted(VALID_RAILS)}")
        st = (status or "DISCOVERED").strip().upper()
        if st not in VALID_STATUSES:
            raise ValueError(f"Invalid status {status!r}; expected one of {sorted(VALID_STATUSES)}")

        ev = max(0, min(100, int(ev_score)))
        now = time.time()
        c_ts = float(created_at) if created_at is not None else now
        closed_ts = now if st in TERMINAL_STATUSES else None

        existing = self._conn.execute(
            "SELECT * FROM revenue_pipeline WHERE lead_id = ?", (lid,)
        ).fetchone()

        if existing is None:
            self._conn.execute(
                """
                INSERT INTO revenue_pipeline (
                    lead_id, channel, payout_rail, ev_score, status, title, url,
                    expected_usd, realized_usd, llm_cost_usd, sandbox_sec,
                    evidence_ref, drop_reason, created_at, updated_at, closed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lid, ch, rail, ev, st, (title or "")[:240], (url or "")[:400],
                    max(0.0, float(expected_usd)), max(0.0, float(realized_usd)),
                    max(0.0, float(llm_cost_usd)), max(0.0, float(sandbox_sec)),
                    (evidence_ref or "")[:160], (drop_reason or "")[:240],
                    c_ts, now, closed_ts,
                ),
            )
        else:
            # Never silently downgrade a PAID lead back to DISCOVERED during radar re-scans
            prev_status = str(existing["status"])
            new_status = prev_status if (prev_status in ("SUBMITTED", "PAID") and st == "DISCOVERED") else st
            new_closed = existing["closed_at"]
            if new_status in TERMINAL_STATUSES and new_closed is None:
                new_closed = now
            self._conn.execute(
                """
                UPDATE revenue_pipeline
                SET channel = ?,
                    payout_rail = ?,
                    ev_score = CASE WHEN ? > 0 THEN ? ELSE ev_score END,
                    status = ?,
                    title = CASE WHEN ? != '' THEN ? ELSE title END,
                    url = CASE WHEN ? != '' THEN ? ELSE url END,
                    expected_usd = CASE WHEN ? > 0 THEN ? ELSE expected_usd END,
                    realized_usd = CASE WHEN ? > 0 THEN ? ELSE realized_usd END,
                    llm_cost_usd = llm_cost_usd + ?,
                    sandbox_sec = sandbox_sec + ?,
                    evidence_ref = CASE WHEN ? != '' THEN ? ELSE evidence_ref END,
                    drop_reason = CASE WHEN ? != '' THEN ? ELSE drop_reason END,
                    updated_at = ?,
                    closed_at = ?
                WHERE lead_id = ?
                """,
                (
                    ch, rail, ev, ev, new_status,
                    (title or "")[:240], (title or "")[:240],
                    (url or "")[:400], (url or "")[:400],
                    max(0.0, float(expected_usd)), max(0.0, float(expected_usd)),
                    max(0.0, float(realized_usd)), max(0.0, float(realized_usd)),
                    max(0.0, float(llm_cost_usd)), max(0.0, float(sandbox_sec)),
                    (evidence_ref or "")[:160], (evidence_ref or "")[:160],
                    (drop_reason or "")[:240], (drop_reason or "")[:240],
                    now, new_closed, lid,
                ),
            )
        self._conn.commit()
        return self.get_lead(lid) or {}

    def get_lead(self, lead_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM revenue_pipeline WHERE lead_id = ?", (lead_id,)
        ).fetchone()
        return dict(row) if row is not None else None

    def transition_status(
        self,
        lead_id: str,
        new_status: str,
        *,
        realized_usd: float | None = None,
        add_llm_cost_usd: float = 0.0,
        add_sandbox_sec: float = 0.0,
        evidence_ref: str = "",
        drop_reason: str = "",
        closed_at: float | None = None,
    ) -> dict[str, Any]:
        st = (new_status or "").strip().upper()
        if st not in VALID_STATUSES:
            raise ValueError(f"Invalid status {new_status!r}")
        cur = self.get_lead(lead_id)
        if cur is None:
            raise KeyError(f"Lead not found: {lead_id}")
        now = time.time()
        c_ts = cur.get("closed_at")
        if st in TERMINAL_STATUSES:
            c_ts = float(closed_at) if closed_at is not None else (c_ts or now)
        real_val = float(realized_usd) if realized_usd is not None else float(cur.get("realized_usd") or 0.0)
        self._conn.execute(
            """
            UPDATE revenue_pipeline
            SET status = ?,
                realized_usd = ?,
                llm_cost_usd = llm_cost_usd + ?,
                sandbox_sec = sandbox_sec + ?,
                evidence_ref = CASE WHEN ? != '' THEN ? ELSE evidence_ref END,
                drop_reason = CASE WHEN ? != '' THEN ? ELSE drop_reason END,
                updated_at = ?,
                closed_at = ?
            WHERE lead_id = ?
            """,
            (
                st,
                max(0.0, real_val),
                max(0.0, float(add_llm_cost_usd)),
                max(0.0, float(add_sandbox_sec)),
                (evidence_ref or "")[:160],
                (evidence_ref or "")[:160],
                (drop_reason or "")[:240],
                (drop_reason or "")[:240],
                now,
                c_ts,
                lead_id,
            ),
        )
        self._conn.commit()
        return self.get_lead(lead_id) or {}

    def roi_report(self, *, days: int = 30, min_attempts_for_demote: int | None = None) -> dict[str, Any]:
        """Compute 7d/30d unit-economics report and zero-conversion channel demotion signals."""
        cfg = load_payout_config()
        demote_threshold = int(
            min_attempts_for_demote
            if min_attempts_for_demote is not None
            else cfg.get("channel_demote_after_zero_conv_attempts", 5)
        )
        window_days = max(1, int(days))
        cutoff = time.time() - (window_days * 86400.0)

        rows = [
            dict(r)
            for r in self._conn.execute(
                "SELECT * FROM revenue_pipeline WHERE created_at >= ? OR updated_at >= ? ORDER BY updated_at DESC",
                (cutoff, cutoff),
            ).fetchall()
        ]

        total_llm_cost = round(sum(float(r["llm_cost_usd"] or 0.0) for r in rows), 4)
        total_realized = round(sum(float(r["realized_usd"] or 0.0) for r in rows), 2)
        total_expected_open = round(
            sum(
                float(r["expected_usd"] or 0.0)
                for r in rows
                if r["status"] in ("STAGED", "POC_VERIFIED", "SUBMITTED")
            ),
            2,
        )
        total_sandbox_sec = round(sum(float(r["sandbox_sec"] or 0.0) for r in rows), 1)
        submitted_count = sum(1 for r in rows if r["status"] in ("SUBMITTED", "PAID", "REJECTED"))
        paid_rows = [r for r in rows if r["status"] == "PAID"]
        dropped_count = sum(1 for r in rows if r["status"] == "DROPPED")

        payout_cycles = [
            max(0.0, (float(r["closed_at"]) - float(r["created_at"])) / 86400.0)
            for r in paid_rows
            if r.get("closed_at") and r.get("created_at")
        ]
        avg_payout_days = round(sum(payout_cycles) / len(payout_cycles), 2) if payout_cycles else None

        by_channel: dict[str, dict[str, Any]] = {}
        demote_alerts: list[dict[str, Any]] = []
        for ch in sorted(VALID_CHANNELS):
            ch_rows = [r for r in rows if r["channel"] == ch]
            ch_submitted = sum(1 for r in ch_rows if r["status"] in ("SUBMITTED", "PAID", "REJECTED"))
            ch_paid = sum(1 for r in ch_rows if r["status"] == "PAID")
            ch_rejected = sum(1 for r in ch_rows if r["status"] == "REJECTED")
            ch_dropped = sum(1 for r in ch_rows if r["status"] == "DROPPED")
            ch_realized = round(sum(float(r["realized_usd"] or 0.0) for r in ch_rows), 2)
            ch_cost = round(sum(float(r["llm_cost_usd"] or 0.0) for r in ch_rows), 4)
            win_rate = round((ch_paid / ch_submitted) * 100.0, 1) if ch_submitted > 0 else 0.0
            should_demote = ch_submitted >= demote_threshold and ch_paid == 0
            by_channel[ch] = {
                "total": len(ch_rows),
                "submitted": ch_submitted,
                "paid": ch_paid,
                "rejected": ch_rejected,
                "dropped": ch_dropped,
                "win_rate_pct": win_rate,
                "realized_usd": ch_realized,
                "llm_cost_usd": ch_cost,
                "net_profit_usd": round(ch_realized - ch_cost, 2),
                "demote_recommended": should_demote,
            }
            if should_demote:
                demote_alerts.append({
                    "channel": ch,
                    "signal": "DEMOTE_CHANNEL",
                    "reason": f"0 paid conversions across {ch_submitted} submitted attempts (>= {demote_threshold})",
                })

        by_rail: dict[str, int] = {}
        for r in rows:
            rail_k = str(r["payout_rail"])
            by_rail[rail_k] = by_rail.get(rail_k, 0) + 1

        return {
            "window_days": window_days,
            "total_leads": len(rows),
            "submitted_artifacts": submitted_count,
            "paid_count": len(paid_rows),
            "dropped_count": dropped_count,
            "overall_win_rate_pct": round((len(paid_rows) / submitted_count) * 100.0, 1) if submitted_count else 0.0,
            "expected_pipeline_usd": total_expected_open,
            "realized_usd": total_realized,
            "llm_cost_usd": total_llm_cost,
            "net_profit_usd": round(total_realized - total_llm_cost, 2),
            "sandbox_sec": total_sandbox_sec,
            "avg_payout_days": avg_payout_days,
            "by_channel": by_channel,
            "by_rail": by_rail,
            "demote_alerts": demote_alerts,
        }

    def backfill_from_submitted_json(self, submitted_path: Path | None = None) -> int:
        """Import historical records from `income/submitted_bounties.json` idempotently."""
        src = submitted_path or SUBMITTED_JSON
        if not src.is_file():
            return 0
        try:
            items = json.loads(src.read_text(encoding="utf-8"))
        except Exception:
            return 0
        if not isinstance(items, list):
            return 0
        imported = 0
        for it in items:
            if not isinstance(it, dict):
                continue
            bid = str(it.get("id") or "").strip()
            repo = str(it.get("repo") or "").strip()
            if not bid:
                continue
            raw_st = str(it.get("status") or "").upper()
            if "PAID" in raw_st or "MERGED" in raw_st:
                st = "PAID"
            elif "CLOSED" in raw_st or "REJECT" in raw_st:
                st = "REJECTED"
            else:
                st = "SUBMITTED"
            rail_info = classify_payout_rail(
                repo=repo,
                url=str(it.get("pr_url") or ""),
                title=str(it.get("title") or ""),
            )
            self.upsert_lead(
                lead_id=f"oss:{bid}",
                channel="OSS_BOUNTY",
                payout_rail=rail_info["rail"],
                ev_score=0 if not rail_info["allowed"] else 60,
                status=st,
                title=str(it.get("title") or ""),
                url=str(it.get("pr_url") or ""),
                expected_usd=float(it.get("usd") or 0.0),
                drop_reason=raw_st if st == "REJECTED" else "",
            )
            imported += 1
        return imported


def sync_bounty_record(
    rec: dict[str, Any],
    status: str,
    *,
    evidence_ref: str = "",
    drop_reason: str = "",
    db_path: Path | None = None,
) -> None:
    """Best-effort zero-token sync from bounty_ctl/radar into `revenue_pipeline`."""
    try:
        bid = str(rec.get("id") or "").strip()
        if not bid:
            return
        rail = str(rec.get("payout_rail") or "")
        if not rail:
            rail = classify_payout_rail(
                repo=str(rec.get("repo") or ""),
                url=str(rec.get("url") or rec.get("pr_url") or ""),
                title=str(rec.get("title") or ""),
            )["rail"]
        with RevenueLedger(db_path=db_path) as ledger:
            ledger.upsert_lead(
                lead_id=f"oss:{bid}",
                channel="OSS_BOUNTY",
                payout_rail=rail,
                ev_score=int(rec.get("ev_score") or 60),
                status=status,
                title=str(rec.get("title") or ""),
                url=str(rec.get("pr_url") or rec.get("url") or ""),
                expected_usd=float(rec.get("usd") or 0.0),
                evidence_ref=evidence_ref,
                drop_reason=drop_reason,
            )
    except Exception:
        pass


def render_roi_report(rep: dict[str, Any]) -> str:
    cycle_txt = f"{rep['avg_payout_days']}d" if rep.get("avg_payout_days") is not None else "n/a"
    lines = [
        f"📊 **[REVENUE ENGINE ROI | LAST {rep['window_days']}D | ZERO-TOKEN LEDGER]**",
        f"• **Net Profit**: **`${rep['net_profit_usd']:.2f}`** "
        f"(Realized: `${rep['realized_usd']:.2f}` − API Cost: `${rep['llm_cost_usd']:.4f}`)",
        f"• **Active Expected Pipeline**: `${rep['expected_pipeline_usd']:.2f}` | "
        f"**Submitted**: `{rep['submitted_artifacts']}` | **Paid**: `{rep['paid_count']}` "
        f"(Win-Rate: `{rep['overall_win_rate_pct']}%`)",
        f"• **Dropped by Gate**: `{rep['dropped_count']}` | "
        f"**Worker Sandbox Time**: `{rep['sandbox_sec']}s` | "
        f"**Avg Payout Cycle**: `{cycle_txt}`",
        "",
        "**По каналам:**",
    ]
    for ch, stats in (rep.get("by_channel") or {}).items():
        flag = " ⚠️ `DEMOTE`" if stats.get("demote_recommended") else ""
        lines.append(
            f"  - `{ch}`: leads=`{stats['total']}` | sub=`{stats['submitted']}` | "
            f"paid=`{stats['paid']}` (`{stats['win_rate_pct']}%`) | "
            f"net=`${stats['net_profit_usd']:.2f}` | dropped=`{stats['dropped']}`{flag}"
        )
    if rep.get("by_rail"):
        rails_s = ", ".join(f"{k}:{v}" for k, v in sorted(rep["by_rail"].items()))
        lines.append(f"\n• **Payout Rails**: `{rails_s}`")
    if rep.get("demote_alerts"):
        lines.append("\n🚨 **Auto-Demote Signals (0% conversion):**")
        for a in rep["demote_alerts"]:
            lines.append(f"  - `{a['channel']}`: {a['reason']} — понизить приоритет в cron!")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="revenue_ledger.py", description="Zero-token Revenue Pipeline & ROI Ledger")
    sub = ap.add_subparsers(dest="cmd")

    p_rep = sub.add_parser("report", help="Render 7d/30d ROI report")
    p_rep.add_argument("--days", type=int, default=30)
    p_rep.add_argument("--json", action="store_true")

    p_bf = sub.add_parser("backfill", help="Import historical PRs from submitted_bounties.json")
    p_bf.add_argument("--json", action="store_true")

    p_paid = sub.add_parser("mark-paid", help="Mark a lead as PAID with realized USD")
    p_paid.add_argument("lead_id")
    p_paid.add_argument("usd", type=float)

    p_drop = sub.add_parser("drop", help="Mark a lead as DROPPED")
    p_drop.add_argument("lead_id")
    p_drop.add_argument("reason", nargs="*")

    args = ap.parse_args(argv if argv is not None else sys.argv[1:])
    cmd = args.cmd or "report"

    with RevenueLedger() as ledger:
        if cmd == "backfill":
            n = ledger.backfill_from_submitted_json()
            out = {"ok": True, "imported": n}
            print(json.dumps(out, ensure_ascii=False) if args.json else f"✅ Backfilled `{n}` historical bounty records into `revenue_pipeline`.")
            return 0

        if cmd == "mark-paid":
            rec = ledger.transition_status(args.lead_id, "PAID", realized_usd=args.usd)
            print(f"💰 Marked `{rec['lead_id']}` as PAID (`${rec['realized_usd']:.2f}`).")
            return 0

        if cmd == "drop":
            reason = " ".join(args.reason).strip() or "manual_drop"
            rec = ledger.transition_status(args.lead_id, "DROPPED", drop_reason=reason)
            print(f"🗑️ Marked `{rec['lead_id']}` as DROPPED (`{reason}`).")
            return 0

        days = int(getattr(args, "days", 30) or 30)
        rep = ledger.roi_report(days=days)
        if getattr(args, "json", False):
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(render_roi_report(rep))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
