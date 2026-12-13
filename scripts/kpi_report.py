#!/usr/bin/env python3
"""
Zero-Token KPI & Unit-Economics Report CLI (`scripts/kpi_report.py`).

Prints conversion funnel, cost per successful outcome, `pid_on` vs `baseline` ablation
comparison, and net effective `EUR/hour` from `core_extensions/kpi_ledger.py`.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "core_extensions"))

from kpi_ledger import KpiLedger, is_bot_event_filtered, should_skip_task_preflight  # noqa: E402


def format_kpi_report(summary: dict[str, Any]) -> str:
    cps = f"{summary['cost_per_success_eur']:.4f} EUR" if summary["cost_per_success_eur"] is not None else "n/a"
    eph = f"{summary['net_eur_per_hour']:.2f} EUR/h" if summary["net_eur_per_hour"] is not None else "n/a"
    lines = [
        f"📊 [BASTIONLAB UNIT-ECONOMICS & KPI REPORT | last {summary['days']}d]",
        f"• Runs: {summary['total_runs']} | Successes (merged+poc_verified): {summary['success_count']} ({summary['conversion_pct']}%)",
        f"• Funnel: " + ", ".join(f"{k}={v}" for k, v in summary["funnel"].items()),
        f"• Economics: Cost={summary['total_cost_eur']:.4f} EUR | Revenue={summary['total_revenue_eur']:.2f} EUR | Net={summary['net_eur']:.2f} EUR",
        f"• Cost / Successful Outcome: {cps} | Effective Rate: {eph} ({summary['human_minutes']} human min)",
    ]
    by_mode = summary.get("by_controller_mode") or {}
    if by_mode:
        lines.append("• Ablation (`pid_on` vs `baseline`):")
        for mode, stats in sorted(by_mode.items()):
            lines.append(
                f"  - {mode}: runs={stats['runs']}, success={stats['success_rate_pct']}%, "
                f"avg_iter={stats['avg_iterations']}, loop_aborts={stats['loop_aborts']}, cost={stats['cost_eur']:.4f} EUR"
            )
    return "\n".join(lines)


def run_smoke() -> int:
    with tempfile.TemporaryDirectory(prefix="bastion_kpi_smoke_") as td:
        db = Path(td) / "kpi.db"
        jsonl = Path(td) / "kpi.jsonl"
        with KpiLedger(db, jsonl_mirror=jsonl) as led:
            led.record_run(
                task_id="pr:acme/core#101", contour="night-bounty", controller_mode="pid_on",
                tokens_in=42000, tokens_out=1800, cost_eur=0.35, iterations=6, loop_aborts=1,
                outcome="merged", human_minutes=12.0, revenue_eur=250.0, commit_sha="abc1234",
            )
            led.record_run(
                task_id="pr:acme/core#102", contour="night-bounty", controller_mode="baseline",
                tokens_in=125000, tokens_out=3200, cost_eur=1.10, iterations=18, loop_aborts=0,
                outcome="aborted", human_minutes=15.0, revenue_eur=0.0, commit_sha="def5678",
            )
            led.record_run(
                task_id="pr:acme/core#102", contour="night-bounty", controller_mode="baseline",
                tokens_in=60000, tokens_out=1200, cost_eur=0.50, iterations=12, loop_aborts=0,
                outcome="aborted", human_minutes=5.0, revenue_eur=0.0, commit_sha="def5678",
            )
            ok_101, _, _ = led.check_task_budget_guard("pr:acme/core#101", commit_sha="abc1234", max_spend_eur=1.50, max_retries_per_sha=2)
            assert ok_101 is True
            ok_102, reason_102, _ = led.check_task_budget_guard("pr:acme/core#102", commit_sha="def5678", max_spend_eur=1.50, max_retries_per_sha=2)
            assert ok_102 is False and "TASK_SPEND_CAP_REACHED" in reason_102
            assert is_bot_event_filtered("dependabot[bot]")[0] is True
            assert is_bot_event_filtered("codecov")[0] is True
            assert is_bot_event_filtered("maintainer-alice")[0] is False
            assert should_skip_task_preflight(competing_open_prs=2, stack_match_score=0.9)[0] is True
            assert should_skip_task_preflight(competing_open_prs=0, stack_match_score=0.85)[0] is False

            summary = led.summarize(days=30)
            assert summary["success_count"] == 1 and summary["net_eur"] == 248.05
            assert summary["by_controller_mode"]["pid_on"]["avg_iterations"] < summary["by_controller_mode"]["baseline"]["avg_iterations"]
            print(format_kpi_report(summary))
            print("✅ [KPI LEDGER & COST BREAKER SMOKE] PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BastionLab Zero-Token KPI & Unit-Economics Report")
    ap.add_argument("--db", default=str(REPO_ROOT / "data" / "workspace" / "memory" / "semantic_memory.db"))
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--smoke", action="store_true", help="Run isolated self-test against temp DB")
    args = ap.parse_args(argv)
    if args.smoke:
        return run_smoke()
    with KpiLedger(Path(args.db)) as led:
        summary = led.summarize(days=args.days)
    print(json.dumps(summary, indent=2) if args.json else format_kpi_report(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
