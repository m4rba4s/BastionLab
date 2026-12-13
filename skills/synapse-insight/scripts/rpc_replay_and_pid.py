#!/usr/bin/env python3
"""
Phase 2: Content-Addressed RPC Replay Log & Affect PID Calibration Telemetry (`rpc_replay_and_pid.py`).

Zero-bloat, fail-closed observability stored inside existing `memory/semantic_memory.db` (`0600`):
  1. Append-Only Content-Addressed RPC Replay Log (`rpc_replay_log`):
     - Records `botz-worker-ipc` (`bounty-worker`) and `botz-browser-ipc` (`aegis-browser`) RPC calls
       with mandatory recursive secret/token redaction BEFORE hashing or storing.
     - Fields: `trace_id`, `sidecar`, `endpoint`, `req_sha256`, `resp_sha256`, `image_digest`,
       `duration_ms`, `exit_status`, `affect_snapshot`.
     - Provides `verify_determinism()` (identical `req_sha256 + image_digest -> identical resp_sha256`),
       zero-container `replay_mock()` for tests, and `export_evidence_ref()` for Phase 1 `evidence_links`.
  2. Affect PID Calibration Telemetry (`affect_pid_events`):
     - Tracks triggers & outcomes of `ANGER_PIVOT`, `EXCITEMENT_FLOW`, and `SERENDIPITY_MODE`
       (`resolved: bool`, `steps_to_resolve`) to calibrate `0.60 / 0.68` thresholds and decay `lambda_i`.
     - Zero-token CLI report (`/dedup pid` and `/dedup replay`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DEFAULT_DB_PATH = WORKSPACE / "memory" / "semantic_memory.db"
AFFECT_JSON = WORKSPACE / "AFFECT.json"

_SENSITIVE_KEY_RX = re.compile(r"(?i)(token|secret|password|passwd|api_?key|authorization|cookie|credential|private_key)")
_SECRET_VALUE_RX = re.compile(
    r"(AQ\.[A-Za-z0-9._-]{12,}|AIza[A-Za-z0-9._-]{16,}|gh[pousr]_[A-Za-z0-9_]{12,}|"
    r"sk-[A-Za-z0-9]{18,}|Bearer\s+[A-Za-z0-9._-]{12,}|"
    r"BEGIN (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY[\s\S]*?END (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY)"
)

VALID_PID_STATES: frozenset[str] = frozenset({"ANGER_PIVOT", "EXCITEMENT_FLOW", "SERENDIPITY_MODE"})
DEFAULT_PID_THRESHOLDS: dict[str, float] = {
    "ANGER_PIVOT": 0.60,
    "EXCITEMENT_FLOW": 0.68,
    "SERENDIPITY_MODE": 0.60,
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS rpc_replay_log (
    trace_id             TEXT PRIMARY KEY,
    ts                   REAL NOT NULL,
    sidecar              TEXT NOT NULL,
    method               TEXT NOT NULL,
    endpoint             TEXT NOT NULL,
    req_sha256           TEXT NOT NULL,
    resp_sha256          TEXT NOT NULL,
    image_digest         TEXT NOT NULL,
    duration_ms          INTEGER NOT NULL DEFAULT 0,
    exit_status          INTEGER NOT NULL DEFAULT 0,
    affect_snapshot_json TEXT NOT NULL DEFAULT '{}',
    req_redacted_json    TEXT NOT NULL DEFAULT '{}',
    resp_redacted_json   TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_rpc_sidecar_req ON rpc_replay_log(sidecar, endpoint, req_sha256, image_digest);
CREATE INDEX IF NOT EXISTS idx_rpc_ts          ON rpc_replay_log(ts DESC);

CREATE TABLE IF NOT EXISTS affect_pid_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    ts               REAL NOT NULL,
    state_name       TEXT NOT NULL CHECK (state_name IN ('ANGER_PIVOT', 'EXCITEMENT_FLOW', 'SERENDIPITY_MODE')),
    trigger_value    REAL NOT NULL,
    threshold_used   REAL NOT NULL,
    resolved         INTEGER,
    steps_to_resolve INTEGER NOT NULL DEFAULT 0,
    outcome_note     TEXT NOT NULL DEFAULT '',
    closed_ts        REAL
);

CREATE INDEX IF NOT EXISTS idx_pid_state_ts ON affect_pid_events(state_name, ts DESC);
"""


def redact_value(obj: Any, extra_secrets: tuple[str, ...] = ()) -> Any:
    """Recursively scrub secrets, tokens, and credentials BEFORE hashing or logging."""
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _SENSITIVE_KEY_RX.search(ks):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = redact_value(v, extra_secrets)
        return out
    if isinstance(obj, list):
        return [redact_value(x, extra_secrets) for x in obj]
    if isinstance(obj, str):
        s = _SECRET_VALUE_RX.sub("[REDACTED]", obj)
        for sec in extra_secrets:
            if sec and len(sec) >= 6:
                s = s.replace(sec, "[REDACTED]")
        return s
    return obj


def canonical_sha256(obj: Any) -> str:
    """Deterministic SHA-256 over canonical sorted JSON."""
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def read_affect_snapshot(workspace: Path = WORKSPACE) -> dict[str, float]:
    """Read compact 4-emotion snapshot (`boredom`, `excitement`, `anger`, `happiness`) in <0.2ms."""
    for p in (workspace / "AFFECT.json", workspace / "memory" / "AFFECT.json"):
        if p.is_file():
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                em = data.get("emotions") or {}
                return {
                    "boredom": round(float(em.get("boredom", 0.0)), 4),
                    "excitement": round(float(em.get("excitement", 0.0)), 4),
                    "anger": round(float(em.get("anger", 0.0)), 4),
                    "happiness": round(float(em.get("happiness", 0.5)), 4),
                }
            except Exception:
                pass
    return {"boredom": 0.0, "excitement": 0.0, "anger": 0.0, "happiness": 0.5}


def _resolve_image_digest(sidecar: str) -> str:
    if sidecar == "bounty-worker":
        return os.environ.get("BOUNTY_WORKER_IMAGE_DIGEST", "bounty-builder-sandbox:fedora44").strip()
    if sidecar == "aegis-browser":
        return os.environ.get("AEGIS_BROWSER_IMAGE_DIGEST", "aegis-browser:patchright").strip()
    return f"{sidecar}:unknown"


def _connect_0600(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=3000;")
    conn.executescript(_SCHEMA_SQL)
    conn.commit()
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    return conn


class RpcReplayStore:
    """Append-only content-addressed RPC replay log & offline deterministic mock replayer."""

    def __init__(self, db_path: Path | None = None, *, workspace: Path = WORKSPACE) -> None:
        self.db_path = Path(db_path or DEFAULT_DB_PATH)
        self.workspace = workspace
        self._conn = _connect_0600(self.db_path)

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> RpcReplayStore:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def append_trace(
        self,
        *,
        sidecar: str,
        method: str,
        endpoint: str,
        req_payload: Any,
        resp_payload: Any,
        exit_status: int,
        duration_ms: int,
        image_digest: str = "",
        affect_snapshot: dict[str, float] | None = None,
        extra_secrets: tuple[str, ...] = (),
        trace_id: str = "",
    ) -> dict[str, Any]:
        """Redact secrets, hash request/response deterministically, and append immutable RPC trace."""
        clean_req = redact_value(req_payload if req_payload is not None else {}, extra_secrets)
        clean_resp = redact_value(resp_payload if resp_payload is not None else {}, extra_secrets)

        req_envelope = {"method": method.upper(), "endpoint": endpoint, "payload": clean_req}
        req_sha = canonical_sha256(req_envelope)
        resp_sha = canonical_sha256({"exit_status": int(exit_status), "response": clean_resp})

        digest = (image_digest or _resolve_image_digest(sidecar)).strip()
        aff = affect_snapshot if affect_snapshot is not None else read_affect_snapshot(self.workspace)
        tid = (trace_id or "").strip() or f"tr_{int(time.time() * 1000)}_{secrets.token_hex(4)}"

        req_json = json.dumps(clean_req, ensure_ascii=False, default=str)[:16384]
        resp_json = json.dumps(clean_resp, ensure_ascii=False, default=str)[:32768]

        self._conn.execute(
            """
            INSERT INTO rpc_replay_log (
                trace_id, ts, sidecar, method, endpoint, req_sha256, resp_sha256,
                image_digest, duration_ms, exit_status, affect_snapshot_json,
                req_redacted_json, resp_redacted_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tid,
                time.time(),
                sidecar,
                method.upper(),
                endpoint,
                req_sha,
                resp_sha,
                digest,
                max(0, int(duration_ms)),
                int(exit_status),
                json.dumps(aff, ensure_ascii=False),
                req_json,
                resp_json,
            ),
        )
        self._conn.commit()
        return {
            "trace_id": tid,
            "sidecar": sidecar,
            "endpoint": endpoint,
            "req_sha256": req_sha,
            "resp_sha256": resp_sha,
            "image_digest": digest,
            "duration_ms": max(0, int(duration_ms)),
            "exit_status": int(exit_status),
            "affect_snapshot": aff,
            "evidence_ref": f"rpc_sha256:{resp_sha[:24]}",
        }

    def export_evidence_ref(self, trace_id: str) -> dict[str, Any]:
        """Export a trace's `resp_sha256` as a Phase-1-ready `evidence_links` payload."""
        row = self._conn.execute("SELECT * FROM rpc_replay_log WHERE trace_id=?", (trace_id,)).fetchone()
        if row is None:
            raise KeyError(f"RPC trace not found: {trace_id}")
        return {
            "artifact_kind": "rpc_evidence_hash",
            "artifact_ref": f"rpc_sha256:{str(row['resp_sha256'])[:24]}",
            "trust_tier": "sandbox_proven",
            "summary": f"{row['sidecar']} {row['method']} {row['endpoint']} exit={row['exit_status']} ({row['duration_ms']}ms)",
        }

    def verify_determinism(self, *, sidecar: str = "") -> dict[str, Any]:
        """Verify invariant: identical (sidecar, endpoint, req_sha256, image_digest) -> identical resp_sha256."""
        if sidecar:
            rows = self._conn.execute(
                "SELECT sidecar, endpoint, req_sha256, image_digest, resp_sha256, trace_id "
                "FROM rpc_replay_log WHERE sidecar=? ORDER BY ts ASC",
                (sidecar,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT sidecar, endpoint, req_sha256, image_digest, resp_sha256, trace_id "
                "FROM rpc_replay_log ORDER BY ts ASC"
            ).fetchall()

        buckets: dict[tuple[str, str, str, str], set[str]] = {}
        for r in rows:
            key = (str(r["sidecar"]), str(r["endpoint"]), str(r["req_sha256"]), str(r["image_digest"]))
            buckets.setdefault(key, set()).add(str(r["resp_sha256"]))

        drifts: list[dict[str, Any]] = []
        for (sc, ep, rsha, img), resp_hashes in buckets.items():
            if len(resp_hashes) > 1:
                drifts.append({
                    "sidecar": sc,
                    "endpoint": ep,
                    "req_sha256": rsha[:16],
                    "image_digest": img,
                    "distinct_resp_hashes": len(resp_hashes),
                })

        return {
            "deterministic": len(drifts) == 0,
            "total_traces": len(rows),
            "unique_request_keys": len(buckets),
            "drift_count": len(drifts),
            "drifts": drifts[:10],
        }

    def replay_mock(
        self,
        *,
        sidecar: str,
        method: str,
        endpoint: str,
        req_payload: Any,
        image_digest: str = "",
        extra_secrets: tuple[str, ...] = (),
    ) -> tuple[int, Any, dict[str, Any]]:
        """Replay a recorded sidecar response/failure offline (0 containers, 0 tokens)."""
        clean_req = redact_value(req_payload if req_payload is not None else {}, extra_secrets)
        req_sha = canonical_sha256({"method": method.upper(), "endpoint": endpoint, "payload": clean_req})
        if image_digest:
            row = self._conn.execute(
                "SELECT * FROM rpc_replay_log WHERE sidecar=? AND endpoint=? AND req_sha256=? AND image_digest=? ORDER BY ts DESC LIMIT 1",
                (sidecar, endpoint, req_sha, image_digest),
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT * FROM rpc_replay_log WHERE sidecar=? AND endpoint=? AND req_sha256=? ORDER BY ts DESC LIMIT 1",
                (sidecar, endpoint, req_sha),
            ).fetchone()
        if row is None:
            raise KeyError(f"No recorded RPC replay fixture for {sidecar} {method} {endpoint} req_sha256={req_sha[:16]}")
        try:
            resp_obj = json.loads(row["resp_redacted_json"])
        except Exception:
            resp_obj = row["resp_redacted_json"]
        meta = {
            "trace_id": str(row["trace_id"]),
            "req_sha256": str(row["req_sha256"]),
            "resp_sha256": str(row["resp_sha256"]),
            "image_digest": str(row["image_digest"]),
            "evidence_ref": f"rpc_sha256:{str(row['resp_sha256'])[:24]}",
        }
        return int(row["exit_status"]), resp_obj, meta


class AffectPidTelemetry:
    """Zero-token calibration logger for Affect PID (`ANGER_PIVOT`, `EXCITEMENT_FLOW`, `SERENDIPITY_MODE`)."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or DEFAULT_DB_PATH)
        self._conn = _connect_0600(self.db_path)

    def close(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self) -> AffectPidTelemetry:
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def record_trigger(
        self,
        state_name: str,
        *,
        trigger_value: float,
        threshold_used: float | None = None,
        note: str = "",
    ) -> int:
        st = (state_name or "").strip().upper()
        if st not in VALID_PID_STATES:
            raise ValueError(f"Invalid PID state {state_name!r}")
        th = float(threshold_used if threshold_used is not None else DEFAULT_PID_THRESHOLDS[st])
        cur = self._conn.execute(
            "INSERT INTO affect_pid_events (ts, state_name, trigger_value, threshold_used, resolved, steps_to_resolve, outcome_note) "
            "VALUES (?, ?, ?, ?, NULL, 0, ?)",
            (time.time(), st, round(float(trigger_value), 4), round(th, 4), (note or "")[:200]),
        )
        self._conn.commit()
        return int(cur.lastrowid or 0)

    def resolve_latest(
        self,
        state_name: str,
        *,
        resolved: bool,
        steps_to_resolve: int = 1,
        outcome_note: str = "",
    ) -> bool:
        st = (state_name or "").strip().upper()
        row = self._conn.execute(
            "SELECT id FROM affect_pid_events WHERE state_name=? AND resolved IS NULL ORDER BY id DESC LIMIT 1",
            (st,),
        ).fetchone()
        if row is None:
            return False
        self._conn.execute(
            "UPDATE affect_pid_events SET resolved=?, steps_to_resolve=?, outcome_note=?, closed_ts=? WHERE id=?",
            (1 if resolved else 0, max(0, int(steps_to_resolve)), (outcome_note or "")[:200], time.time(), int(row["id"])),
        )
        self._conn.commit()
        return True

    def step_pending_and_evaluate(
        self,
        *,
        errors_count: int,
        tool_calls_count: int,
        verification_calls: int,
        max_window_steps: int = 4,
    ) -> None:
        """Advance open PID episodes on each turn delta and resolve succeeded/failed outcomes automatically."""
        open_rows = self._conn.execute(
            "SELECT id, state_name, steps_to_resolve FROM affect_pid_events WHERE resolved IS NULL ORDER BY id ASC"
        ).fetchall()
        now = time.time()
        for r in open_rows:
            eid = int(r["id"])
            st = str(r["state_name"])
            steps = int(r["steps_to_resolve"]) + 1
            if st == "ANGER_PIVOT":
                if errors_count == 0 and tool_calls_count > 0:
                    self._conn.execute(
                        "UPDATE affect_pid_events SET resolved=1, steps_to_resolve=?, outcome_note='recovered_clean_tool', closed_ts=? WHERE id=?",
                        (steps, now, eid),
                    )
                elif steps >= max_window_steps:
                    self._conn.execute(
                        "UPDATE affect_pid_events SET resolved=0, steps_to_resolve=?, outcome_note='loop_not_resolved_in_window', closed_ts=? WHERE id=?",
                        (steps, now, eid),
                    )
                else:
                    self._conn.execute("UPDATE affect_pid_events SET steps_to_resolve=? WHERE id=?", (steps, eid))
            elif st == "EXCITEMENT_FLOW":
                if verification_calls > 0 and errors_count == 0:
                    self._conn.execute(
                        "UPDATE affect_pid_events SET resolved=1, steps_to_resolve=?, outcome_note='verified_progress', closed_ts=? WHERE id=?",
                        (steps, now, eid),
                    )
                elif errors_count >= 2 or steps >= max_window_steps:
                    self._conn.execute(
                        "UPDATE affect_pid_events SET resolved=0, steps_to_resolve=?, outcome_note='no_verified_progress', closed_ts=? WHERE id=?",
                        (steps, now, eid),
                    )
                else:
                    self._conn.execute("UPDATE affect_pid_events SET steps_to_resolve=? WHERE id=?", (steps, eid))
        self._conn.commit()

    def calibration_report(self, *, days: int = 30) -> dict[str, Any]:
        """Compute hit-rate statistics & threshold/lambda calibration hints for each Affect PID state."""
        cutoff = time.time() - (max(1, int(days)) * 86400.0)
        rows = [
            dict(r)
            for r in self._conn.execute(
                "SELECT * FROM affect_pid_events WHERE ts >= ? ORDER BY ts DESC", (cutoff,)
            ).fetchall()
        ]
        by_state: dict[str, dict[str, Any]] = {}
        recommendations: list[str] = []
        for st in sorted(VALID_PID_STATES):
            st_rows = [r for r in rows if r["state_name"] == st]
            closed = [r for r in st_rows if r["resolved"] is not None]
            hits = [r for r in closed if int(r["resolved"]) == 1]
            hit_rate = round((len(hits) / len(closed)) * 100.0, 1) if closed else None
            avg_steps = round(sum(int(r["steps_to_resolve"]) for r in hits) / len(hits), 2) if hits else None
            by_state[st] = {
                "triggered": len(st_rows),
                "closed": len(closed),
                "resolved_true": len(hits),
                "resolved_false": len(closed) - len(hits),
                "hit_rate_pct": hit_rate,
                "avg_steps_to_resolve": avg_steps,
                "current_threshold": DEFAULT_PID_THRESHOLDS[st],
            }
            if len(closed) >= 3 and hit_rate is not None:
                if hit_rate < 50.0:
                    recommendations.append(
                        f"{st}: low hit-rate ({hit_rate}% over {len(closed)} runs) — tighten threshold or adjust decay lambda_i"
                    )
                elif hit_rate >= 80.0:
                    recommendations.append(
                        f"{st}: strong calibration ({hit_rate}% over {len(closed)} runs) — keep current threshold ({DEFAULT_PID_THRESHOLDS[st]})"
                    )
        return {
            "window_days": max(1, int(days)),
            "total_events": len(rows),
            "by_state": by_state,
            "recommendations": recommendations,
        }


def record_rpc_trace_safe(
    sidecar: str,
    method: str,
    endpoint: str,
    req_payload: Any,
    resp_payload: Any,
    exit_status: int,
    duration_ms: int,
    *,
    extra_secrets: tuple[str, ...] = (),
    db_path: Path | None = None,
) -> dict[str, Any] | None:
    """Fail-open 1-line helper for worker_ctl.py and browser_ctl.py (never disrupts RPC calls)."""
    try:
        with RpcReplayStore(db_path=db_path) as store:
            return store.append_trace(
                sidecar=sidecar,
                method=method,
                endpoint=endpoint,
                req_payload=req_payload,
                resp_payload=resp_payload,
                exit_status=exit_status,
                duration_ms=duration_ms,
                extra_secrets=extra_secrets,
            )
    except Exception:
        return None


def render_pid_report(rep: dict[str, Any]) -> str:
    lines = [
        f"🎛️ **[AFFECT PID CALIBRATION TELEMETRY | LAST {rep['window_days']}D | {rep['total_events']} EVENTS]**",
    ]
    for st, info in (rep.get("by_state") or {}).items():
        hr = f"{info['hit_rate_pct']}%" if info["hit_rate_pct"] is not None else "n/a"
        avg_s = f"{info['avg_steps_to_resolve']}" if info["avg_steps_to_resolve"] is not None else "n/a"
        lines.append(
            f"• **`{st}`** (th=`{info['current_threshold']}`): triggers=`{info['triggered']}` | "
            f"resolved=`{info['resolved_true']}/{info['closed']}` (`{hr}`) | avg_steps=`{avg_s}`"
        )
    if rep.get("recommendations"):
        lines.append("\n📐 **Calibration Hints (`lambda_i` / thresholds):**")
        for rec in rep["recommendations"]:
            lines.append(f"  - {rec}")
    return "\n".join(lines)


def render_replay_report(det: dict[str, Any]) -> str:
    status_icon = "🟢 DETERMINISTIC" if det["deterministic"] else f"🔴 DRIFT DETECTED ({det['drift_count']})"
    lines = [
        f"📼 **[CONTENT-ADDRESSED RPC REPLAY LOG | {status_icon}]**",
        f"• **Total Traces**: `{det['total_traces']}` | **Unique `(req_sha256, image_digest)` Keys**: `{det['unique_request_keys']}` | **Drifts**: `{det['drift_count']}`",
    ]
    for d in det.get("drifts") or []:
        lines.append(
            f"  - ⚠️ `{d['sidecar']} {d['endpoint']}` req=`{d['req_sha256']}` img=`{d['image_digest']}` -> `{d['distinct_resp_hashes']}` differing responses"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rpc_replay_and_pid.py", description="RPC Replay Log & Affect PID Telemetry CLI")
    sub = ap.add_subparsers(dest="cmd")

    p_pid = sub.add_parser("pid", help="Show Affect PID calibration telemetry report")
    p_pid.add_argument("--days", type=int, default=30)
    p_pid.add_argument("--json", action="store_true")

    p_fb = sub.add_parser("serendipity-feedback", help="Record operator accept/reject feedback for latest SERENDIPITY_MODE")
    p_fb.add_argument("decision", choices=["accept", "reject"])
    p_fb.add_argument("note", nargs="*")

    p_rep = sub.add_parser("replay", help="Verify determinism across recorded sidecar RPC traces")
    p_rep.add_argument("--sidecar", default="")
    p_rep.add_argument("--json", action="store_true")

    args = ap.parse_args(argv if argv is not None else sys.argv[1:])
    cmd = args.cmd or "pid"

    if cmd == "serendipity-feedback":
        with AffectPidTelemetry() as tel:
            ok = tel.resolve_latest(
                "SERENDIPITY_MODE",
                resolved=(args.decision == "accept"),
                steps_to_resolve=1,
                outcome_note=" ".join(args.note).strip() or f"operator_{args.decision}",
            )
        print(f"✅ SERENDIPITY_MODE feedback recorded (`{args.decision}`, updated=`{ok}`).")
        return 0

    if cmd == "replay":
        with RpcReplayStore() as store:
            det = store.verify_determinism(sidecar=getattr(args, "sidecar", ""))
        print(json.dumps(det, ensure_ascii=False, indent=2) if getattr(args, "json", False) else render_replay_report(det))
        return 0 if det["deterministic"] else 1

    with AffectPidTelemetry() as tel:
        rep = tel.calibration_report(days=int(getattr(args, "days", 30) or 30))
    print(json.dumps(rep, ensure_ascii=False, indent=2) if getattr(args, "json", False) else render_pid_report(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
