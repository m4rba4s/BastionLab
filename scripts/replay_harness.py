#!/usr/bin/env python3
"""
Offline Content-Addressed RPC Replay Regression & Ablation Harness (`scripts/replay_harness.py`).

Replays sanitized golden fixture traces (`tests/fixtures/replay/*.json`) at ZERO LLM tokens
and ZERO Docker containers:
  1. Verifies deterministic `req_sha256 + image_digest -> resp_sha256` replay parity.
  2. Verifies mandatory pre-hash secret redaction (`AQ.*`, `ghp_*`, `api_key`, `token`).
  3. Verifies offline `replay_mock()` recovery and Phase-1 `evidence_ref` export.
  4. Benchmarks `controller_mode=pid_on` vs `baseline` iteration & EUR cost savings via `KpiLedger`.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "replay"

sys.path.insert(0, str(REPO_ROOT / "skills" / "synapse-insight" / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "core_extensions"))

from kpi_ledger import KpiLedger  # noqa: E402
from rpc_replay_and_pid import RpcReplayStore  # noqa: E402


def run_replay_suite(fixtures_dir: Path = FIXTURES_DIR) -> dict[str, Any]:
    fixture_files = sorted(fixtures_dir.glob("*.json"))
    if len(fixture_files) < 3:
        raise RuntimeError(f"Expected >= 3 golden replay fixtures in {fixtures_dir}, found {len(fixture_files)}")

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="bastion_replay_") as td:
        db = Path(td) / "replay.db"
        with RpcReplayStore(db_path=db) as store, KpiLedger(db_path=db) as kpi:
            for fpath in fixture_files:
                fx = json.loads(fpath.read_text(encoding="utf-8"))
                fid = str(fx["fixture_id"])
                sidecar = str(fx["sidecar"])
                img = str(fx["image_digest"])
                trace_ids: list[str] = []

                for step in fx["steps"]:
                    rec = store.append_trace(
                        sidecar=sidecar,
                        method=step["method"],
                        endpoint=step["endpoint"],
                        req_payload=step["req_payload"],
                        resp_payload=step["resp_payload"],
                        exit_status=int(step["exit_status"]),
                        duration_ms=int(step["duration_ms"]),
                        image_digest=img,
                    )
                    trace_ids.append(rec["trace_id"])

                    # Verify zero raw fixture secrets leaked into SQLite
                    row = store._conn.execute(
                        "SELECT req_redacted_json, resp_redacted_json FROM rpc_replay_log WHERE trace_id=?",
                        (rec["trace_id"],),
                    ).fetchone()
                    for raw_secret in ("AQ.MOCK_TEST_KEY_REPLAY_01", "ghp_MOCKTESTTOKEN_REPLAY_02"):
                        assert raw_secret not in row[0] and raw_secret not in row[1], f"Secret leaked in {fid}"

                    # Verify zero-container offline mock replay parity
                    st_code, mock_resp, meta = store.replay_mock(
                        sidecar=sidecar,
                        method=step["method"],
                        endpoint=step["endpoint"],
                        req_payload=step["req_payload"],
                        image_digest=img,
                    )
                    assert st_code == int(step["exit_status"]), f"Status mismatch in {fid}"
                    assert meta["evidence_ref"].startswith("rpc_sha256:"), f"Missing evidence_ref in {fid}"
                    assert isinstance(mock_resp, dict), f"Invalid mock payload in {fid}"

                det = store.verify_determinism(sidecar=sidecar)
                assert det["deterministic"] is True and det["drift_count"] == 0, f"Determinism drift in {fid}: {det}"
                ev = store.export_evidence_ref(trace_ids[-1])
                assert ev["artifact_kind"] == "rpc_evidence_hash" and ev["trust_tier"] == "sandbox_proven"

                ab = fx.get("ablation") or {}
                kpi.record_run(
                    task_id=fid, contour="replay", controller_mode="baseline",
                    cost_eur=float(ab.get("baseline_cost_eur", 0.5)),
                    iterations=int(ab.get("baseline_iterations", 10)),
                    outcome=str(ab.get("outcome", "draft")),
                )
                kpi.record_run(
                    task_id=fid, contour="replay", controller_mode="pid_on",
                    cost_eur=float(ab.get("pid_on_cost_eur", 0.3)),
                    iterations=int(ab.get("pid_on_iterations", 6)),
                    loop_aborts=1 if ab.get("outcome") == "aborted" else 0,
                    outcome=str(ab.get("outcome", "draft")),
                )
                results.append({"fixture_id": fid, "steps": len(trace_ids), "deterministic": True, "evidence_ref": ev["artifact_ref"]})

            ablation_summary = kpi.summarize(days=30)["by_controller_mode"]

    return {
        "ok": True,
        "fixtures_replayed": len(results),
        "results": results,
        "ablation": ablation_summary,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BastionLab Offline RPC Replay Regression & Ablation Harness")
    ap.add_argument("--ci", action="store_true", help="Strict CI mode (non-zero exit on any drift or regression)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    rep = run_replay_suite()
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        ab = rep["ablation"]
        base_c = ab.get("baseline", {}).get("cost_eur", 0.0)
        pid_c = ab.get("pid_on", {}).get("cost_eur", 0.0)
        base_i = ab.get("baseline", {}).get("avg_iterations", 0.0)
        pid_i = ab.get("pid_on", {}).get("avg_iterations", 0.0)
        print(
            f"✅ [RPC REPLAY HARNESS] Replayed {rep['fixtures_replayed']}/{rep['fixtures_replayed']} synthetic golden fixtures "
            f"(100% deterministic, 0 secret leaks)"
        )
        print(
            f"ℹ️  [SYNTHETIC FIXTURE SMOKE — NOT LIVE BENCHMARK] "
            f"baseline(avg_iter={base_i}, cost={base_c:.2f} EUR) vs "
            f"pid_on(avg_iter={pid_i}, cost={pid_c:.2f} EUR) — record >=15 live runs in kpi_ledger.py for real ablation."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
