#!/usr/bin/env python3
"""
Item 1: Unified Funnel & Unit-Economics Ledger (`bastion/funnel.py`).

Single canonical entity `lead -> action -> outcome -> EUR` across ALL tracks:
  `pitch` | `bounty` | `contest` | `contract`

Tracks per lead:
  - hours_spent, tokens_in, tokens_out, token_cost_eur
  - status (`discovered`, `sent`, `triaged`, `reply`, `interview`, `poc_verified`,
    `submitted`, `invoiced`, `paid`, `rejected`, `dropped`)
  - expected_eur, paid_eur, platform, tax_note
  - sent_at, followup_due (auto +6d for pitches, +14d for bounties/contests)

Features:
  - Append/upsert in `0600` SQLite (`unified_funnel` table)
  - 1-click export to human-readable CSV (`0600`) so operator & agent share one source of truth
  - Weekly zero-token report computing `EUR/hour` by track, `KEEP`/`CUT` recommendations,
    and overdue follow-up reminders.
"""
from __future__ import annotations

import csv
import datetime as dt
import os
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any

VALID_TRACKS = frozenset({"pitch", "bounty", "contest", "contract"})
VALID_STATUSES = frozenset({
    "discovered",
    "sent",
    "triaged",
    "reply",
    "interview",
    "poc_verified",
    "submitted",
    "invoiced",
    "paid",
    "rejected",
    "dropped",
})
SENT_LIKE_STATUSES = frozenset({"sent", "triaged", "reply", "interview", "submitted", "invoiced", "paid", "rejected"})
REPLY_LIKE_STATUSES = frozenset({"triaged", "reply", "interview", "invoiced", "paid"})


def _iso_date(offset_days: int = 0) -> str:
    return (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=offset_days)).strftime("%Y-%m-%d")


class UnifiedFunnel:
    """Single source of truth for lead -> action -> outcome -> EUR across all tracks."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def _init_schema(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS unified_funnel (
                lead_id TEXT PRIMARY KEY,
                track TEXT NOT NULL,
                target TEXT NOT NULL,
                platform TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'discovered',
                hours_spent REAL NOT NULL DEFAULT 0.0,
                tokens_in INTEGER NOT NULL DEFAULT 0,
                tokens_out INTEGER NOT NULL DEFAULT 0,
                token_cost_eur REAL NOT NULL DEFAULT 0.0,
                expected_eur REAL NOT NULL DEFAULT 0.0,
                paid_eur REAL NOT NULL DEFAULT 0.0,
                tax_note TEXT NOT NULL DEFAULT '',
                sent_at TEXT NOT NULL DEFAULT '',
                followup_due TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                created_ts REAL NOT NULL,
                updated_ts REAL NOT NULL
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_funnel_track_status ON unified_funnel (track, status)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_funnel_followup ON unified_funnel (followup_due)")
        self._conn.commit()

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> "UnifiedFunnel":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def upsert_lead(
        self,
        *,
        lead_id: str,
        track: str,
        target: str,
        platform: str = "",
        status: str = "discovered",
        hours_spent: float = 0.0,
        tokens_in: int = 0,
        tokens_out: int = 0,
        token_cost_eur: float = 0.0,
        expected_eur: float = 0.0,
        paid_eur: float = 0.0,
        tax_note: str = "",
        sent_at: str = "",
        followup_due: str = "",
        notes: str = "",
    ) -> dict[str, Any]:
        tr = track.strip().lower()
        if tr not in VALID_TRACKS:
            raise ValueError(f"Invalid track {track!r}; expected one of {sorted(VALID_TRACKS)}")
        st = status.strip().lower()
        if st not in VALID_STATUSES:
            raise ValueError(f"Invalid status {status!r}; expected one of {sorted(VALID_STATUSES)}")

        now = time.time()
        existing = self._conn.execute("SELECT * FROM unified_funnel WHERE lead_id = ?", (lead_id,)).fetchone()
        eff_sent = sent_at or (existing["sent_at"] if existing else "")
        if not eff_sent and st in ("sent", "submitted"):
            eff_sent = _iso_date(0)

        eff_followup = followup_due or (existing["followup_due"] if existing else "")
        if not eff_followup and st in ("sent", "submitted", "triaged", "invoiced"):
            eff_followup = _iso_date(6 if tr in ("pitch", "contract") else 14)
        if st in ("paid", "rejected", "dropped"):
            eff_followup = ""

        if existing is None:
            self._conn.execute(
                """
                INSERT INTO unified_funnel (
                    lead_id, track, target, platform, status, hours_spent,
                    tokens_in, tokens_out, token_cost_eur, expected_eur, paid_eur,
                    tax_note, sent_at, followup_due, notes, created_ts, updated_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lead_id, tr, target, platform, st, max(0.0, float(hours_spent)),
                    max(0, int(tokens_in)), max(0, int(tokens_out)), max(0.0, float(token_cost_eur)),
                    max(0.0, float(expected_eur)), max(0.0, float(paid_eur)),
                    tax_note, eff_sent, eff_followup, notes, now, now,
                ),
            )
        else:
            self._conn.execute(
                """
                UPDATE unified_funnel
                SET track=?, target=?, platform=?, status=?,
                    hours_spent = hours_spent + ?,
                    tokens_in = tokens_in + ?,
                    tokens_out = tokens_out + ?,
                    token_cost_eur = token_cost_eur + ?,
                    expected_eur = CASE WHEN ? > 0 THEN ? ELSE expected_eur END,
                    paid_eur = CASE WHEN ? > 0 THEN ? ELSE paid_eur END,
                    tax_note = CASE WHEN ? != '' THEN ? ELSE tax_note END,
                    sent_at = ?,
                    followup_due = ?,
                    notes = CASE WHEN ? != '' THEN ? ELSE notes END,
                    updated_ts = ?
                WHERE lead_id = ?
                """,
                (
                    tr, target, platform or existing["platform"], st,
                    max(0.0, float(hours_spent)),
                    max(0, int(tokens_in)), max(0, int(tokens_out)), max(0.0, float(token_cost_eur)),
                    float(expected_eur), float(expected_eur),
                    float(paid_eur), float(paid_eur),
                    tax_note, tax_note,
                    eff_sent, eff_followup,
                    notes, notes,
                    now, lead_id,
                ),
            )
        self._conn.commit()
        row = self._conn.execute("SELECT * FROM unified_funnel WHERE lead_id = ?", (lead_id,)).fetchone()
        return dict(row)

    def due_followups(self, *, as_of_date: str | None = None) -> list[dict[str, Any]]:
        today = as_of_date or _iso_date(0)
        rows = self._conn.execute(
            """
            SELECT * FROM unified_funnel
            WHERE followup_due != '' AND followup_due <= ?
              AND status NOT IN ('paid', 'rejected', 'dropped')
            ORDER BY followup_due ASC
            """,
            (today,),
        ).fetchall()
        return [dict(r) for r in rows]

    def export_csv(self, csv_path: Path | str) -> Path:
        out = Path(csv_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        rows = self._conn.execute("SELECT * FROM unified_funnel ORDER BY updated_ts DESC").fetchall()
        cols = [
            "lead_id", "track", "target", "platform", "status", "hours_spent",
            "token_cost_eur", "expected_eur", "paid_eur", "sent_at", "followup_due", "tax_note", "notes",
        ]
        fd, tmp = tempfile.mkstemp(dir=str(out.parent), prefix=".funnel_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=cols)
                w.writeheader()
                for r in rows:
                    d = dict(r)
                    w.writerow({c: d.get(c, "") for c in cols})
            os.chmod(tmp, 0o600)
            os.replace(tmp, out)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        return out

    def weekly_report(self, *, days: int = 30) -> dict[str, Any]:
        cutoff = time.time() - (max(1, int(days)) * 86400.0)
        rows = [
            dict(r)
            for r in self._conn.execute(
                "SELECT * FROM unified_funnel WHERE updated_ts >= ? ORDER BY updated_ts DESC",
                (cutoff,),
            ).fetchall()
        ]
        by_track: dict[str, dict[str, Any]] = {}
        totals = {"leads": 0, "sent": 0, "replies": 0, "paid_count": 0, "hours": 0.0, "token_cost_eur": 0.0, "paid_eur": 0.0}

        for r in rows:
            tr = str(r["track"])
            st = str(r["status"])
            b = by_track.setdefault(tr, {
                "leads": 0, "sent": 0, "replies": 0, "paid_count": 0,
                "hours": 0.0, "token_cost_eur": 0.0, "paid_eur": 0.0,
            })
            for bucket in (b, totals):
                bucket["leads"] += 1
                if st in SENT_LIKE_STATUSES:
                    bucket["sent"] += 1
                if st in REPLY_LIKE_STATUSES:
                    bucket["replies"] += 1
                if st == "paid":
                    bucket["paid_count"] += 1
                bucket["hours"] += float(r["hours_spent"] or 0.0)
                bucket["token_cost_eur"] += float(r["token_cost_eur"] or 0.0)
                bucket["paid_eur"] += float(r["paid_eur"] or 0.0)

        decisions: list[str] = []
        for tr, b in sorted(by_track.items()):
            net = b["paid_eur"] - b["token_cost_eur"]
            b["net_eur"] = round(net, 2)
            b["hours"] = round(b["hours"], 2)
            b["token_cost_eur"] = round(b["token_cost_eur"], 4)
            b["paid_eur"] = round(b["paid_eur"], 2)
            b["eur_per_hour"] = round(net / b["hours"], 2) if b["hours"] > 0 else 0.0
            if b["sent"] >= 10 and b["replies"] == 0 and b["paid_eur"] == 0:
                b["verdict"] = "CUT_OR_REWRITE"
                decisions.append(f"CUT/REWRITE track '{tr}': {b['sent']} sent, 0 replies, 0 EUR")
            elif b["hours"] >= 15.0 and b["eur_per_hour"] <= 0.0:
                b["verdict"] = "CUT_OR_REFRAME"
                decisions.append(f"CUT/REFRAME track '{tr}': {b['hours']}h spent, {b['eur_per_hour']} EUR/h")
            elif b["paid_eur"] > 0:
                b["verdict"] = "SCALE"
                decisions.append(f"SCALE track '{tr}': {b['paid_eur']} EUR ({b['eur_per_hour']} EUR/h)")
            else:
                b["verdict"] = "COLLECTING_DATA"

        tot_net = totals["paid_eur"] - totals["token_cost_eur"]
        totals["net_eur"] = round(tot_net, 2)
        totals["hours"] = round(totals["hours"], 2)
        totals["token_cost_eur"] = round(totals["token_cost_eur"], 4)
        totals["paid_eur"] = round(totals["paid_eur"], 2)
        totals["eur_per_hour"] = round(tot_net / totals["hours"], 2) if totals["hours"] > 0 else 0.0

        return {
            "days": days,
            "totals": totals,
            "by_track": by_track,
            "decisions": decisions,
            "due_followups": self.due_followups(),
        }


def format_weekly_report(rep: dict[str, Any]) -> str:
    t = rep["totals"]
    lines = [
        f"=== BASTIONLAB UNIFIED FUNNEL REPORT (last {rep['days']}d) ===",
        f"Total: leads={t['leads']} | sent={t['sent']} | replies={t['replies']} | paid={t['paid_count']} | "
        f"hours={t['hours']}h | tokens={t['token_cost_eur']:.2f} EUR | paid={t['paid_eur']:.2f} EUR | net={t['eur_per_hour']:.2f} EUR/h",
    ]
    for tr, b in sorted(rep["by_track"].items()):
        lines.append(
            f"  - [{tr:<8}] sent={b['sent']} replies={b['replies']} paid={b['paid_eur']:.2f} EUR "
            f"hours={b['hours']}h rate={b['eur_per_hour']:.2f} EUR/h -> {b['verdict']}"
        )
    if rep["decisions"]:
        lines.append("Decisions:")
        for d in rep["decisions"]:
            lines.append(f"  * {d}")
    if rep["due_followups"]:
        lines.append(f"Follow-ups Due ({len(rep['due_followups'])}):")
        for f in rep["due_followups"][:10]:
            lines.append(f"  * [{f['followup_due']}] {f['lead_id']} ({f['track']}, {f['status']}) -> {f['target']}")
    return "\n".join(lines)
