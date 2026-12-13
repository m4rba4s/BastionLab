#!/usr/bin/env python3
"""
BastionLab Standalone Zero-Key CLI (`bastion` / `python3 -m bastion`).

Runs locally with ZERO LLM API keys, ZERO Telegram credentials, and ZERO Docker requirement:
  bastion demo                                 # 15s offline security verification walkthrough
  bastion funnel add|weekly|followups|export   # Item 1: Unified lead -> EUR/h ledger
  bastion scope register|check|list            # Item 3: Fail-closed Legal Scope-Guard & NDA lock
  bastion gate-diff <patch.diff>               # AI-PR Reputation/OpSec + Blind Critic diff gate
  bastion audit-code <path> [--sarif out.json] # SAST + Blind Auto-Refutation + SARIF 2.1.0
  bastion doctor                               # OpSec, Compose/Seccomp & Kill-Switch audit
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from bastion import __version__
from bastion.funnel import UnifiedFunnel, format_weekly_report
from bastion.program_scope import ProgramScopeGuard, is_kill_switch_active

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STATE_DIR = Path.home() / ".bastionlab"


def _add_skill_paths() -> None:
    for rel in (
        "skills/night-bounty/scripts",
        "skills/purple-apt/scripts",
        "skills/self-modify/scripts",
        "skills/web-inspector/scripts",
        "skills/ast-hunter/scripts",
        "skills/synapse-insight/scripts",
    ):
        p = REPO_ROOT / rel
        if p.is_dir() and str(p) not in sys.path:
            sys.path.insert(0, str(p))


def findings_to_sarif(findings: list[dict[str, Any]], *, tool_version: str = __version__) -> dict[str, Any]:
    """Convert survived security findings to standard GitHub Code Scanning SARIF 2.1.0."""
    level_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in findings:
        rid = str(f.get("rule_id") or "BASTION_RULE")
        if rid not in rules_seen:
            rules_seen[rid] = {
                "id": rid,
                "name": rid,
                "shortDescription": {"text": str(f.get("description") or rid)[:240]},
                "help": {"text": str(f.get("remediation") or "Review and remediate finding.")[:400]},
                "properties": {"tags": [str(f.get("cwe") or "security"), str(f.get("mitre") or "T1190")]},
            }
        results.append({
            "ruleId": rid,
            "level": level_map.get(str(f.get("severity") or "MEDIUM").upper(), "warning"),
            "message": {"text": f"{f.get('description', rid)} | Fix: {f.get('remediation', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("file") or "unknown")},
                    "region": {"startLine": max(1, int(f.get("line") or 1))},
                }
            }],
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "BastionLab",
                    "version": tool_version,
                    "informationUri": "https://github.com/m4rba4s/BastionLab",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
        }],
    }


def cmd_demo(_args: argparse.Namespace) -> int:
    _add_skill_paths()
    import api_policy_diff as apd
    import blind_critic as bc
    import web3_systems_auditor as aud

    print(f"=== BastionLab v{__version__} Offline Zero-Key Demo ===")
    # 1. AI-PR Diff Gate catches test-skipping & eval
    bad_diff = (
        "--- a/src/auth.py\n+++ b/src/auth.py\n@@ -1,2 +1,4 @@\n"
        "+def verify(tok):\n+    return eval(tok)\n"
        "--- a/tests/test_auth.py\n+++ b/tests/test_auth.py\n@@ -1,2 +1,3 @@\n"
        "+@pytest.mark.skip\n-    assert verify('bad') is False\n+    assert True\n"
    )
    c_res = bc.critique_bounty_patch("Fix token verification", bad_diff)
    print(f"[1/4] AI-PR Blind Critic Gate: verdict={c_res['verdict']} (caught {len(c_res['issues'])} defects)")

    # 2. SAST + Auto-Refutation prunes guarded false positive, keeps unguarded sink
    with tempfile.TemporaryDirectory(prefix="bastion_demo_") as td:
        root = Path(td)
        (root / "Guarded.sol").write_text(
            "contract Guarded {\n  function w() external nonReentrant {\n    msg.sender.call{value: 1}('');\n  }\n}\n",
            encoding="utf-8",
        )
        (root / "Vulnerable.sol").write_text(
            "contract Vulnerable {\n  mapping(address => uint256) balances;\n"
            "  function w() external {\n    (bool ok,) = msg.sender.call{value: balances[msg.sender]}('');\n"
            "    require(ok);\n    balances[msg.sender] = 0;\n  }\n}\n",
            encoding="utf-8",
        )
        scan = aud.scan_target(root)
        ref = bc.refute_scan_report(scan, root, db_path=root / "mem.db")
        sarif = findings_to_sarif(ref["survived"])
        print(
            f"[2/4] SAST + Blind Refutation: raw={scan['total_findings']} -> "
            f"survived={ref['survived_count']} (refuted_fp={ref['refuted_count']}), "
            f"SARIF results={len(sarif['runs'][0]['results'])}"
        )

        # 3. Program Scope-Guard enforces Safe Harbor & NDA no-external-LLM lock
        sg = ProgramScopeGuard(root / "scope.json")
        sg.register_program(
            program_id="demo_fintech",
            platform="client_roe",
            in_scope_assets=["https://api.staging.demo.example/v1/"],
            out_of_scope_assets=["https://api.staging.demo.example/v1/billing/"],
            safe_harbor=False,
            client_roe_ref="ROE-2026-001",
            nda_no_external_llm=True,
        )
        ok_scope = sg.assert_action_authorized(
            program_id="demo_fintech",
            target="https://api.staging.demo.example/v1/accounts/1001",
            action="passive_audit",
            uses_external_llm=False,
        )
        nda_blocked = False
        try:
            sg.assert_action_authorized(
                program_id="demo_fintech",
                target="https://api.staging.demo.example/v1/accounts/1001",
                uses_external_llm=True,
            )
        except PermissionError:
            nda_blocked = True
        print(f"[3/4] Legal Scope-Guard: authorized={ok_scope['authorized']} | NDA external-LLM blocked={nda_blocked}")

        # 4. Differential API Policy Verifier on mocked endpoint
        def _mock_exec(req: dict[str, Any]) -> dict[str, Any]:
            if req["check_name"] == "resource_isolation_check":
                return {"status": 200, "headers": {}, "body": json.dumps({"id": 1002, "email": "other@demo.example"})}
            if req["check_name"] == "baseline":
                return {"status": 200, "headers": {}, "body": json.dumps({"id": 1001, "email": "alice@demo.example"})}
            return {"status": 403, "headers": {}, "body": json.dumps({"error": "forbidden"})}

        api_res = apd.run_policy_diff_audit(
            {"method": "GET", "url": "https://api.staging.demo.example/v1/accounts/1001", "headers": {"Authorization": "Bearer demo_tok_12345"}},
            allowlist=["https://api.staging.demo.example/v1/"],
            http_executor=_mock_exec,
            reports_dir=root / "reports",
            db_path=root / "mem.db",
            forge_detections=True,
        )
        found = [a["finding_type"] for a in api_res["anomalies"]]
        print(f"[4/4] Differential API Verifier: anomalies={found} (0600 redacted report + Suricata/Sigma forged)")

    print("=== Demo Complete (0 API keys, 0 network calls, 0 LLM tokens) ===")
    return 0


def cmd_gate_diff(args: argparse.Namespace) -> int:
    _add_skill_paths()
    import blind_critic as bc
    import bounty_ctl as bctl

    diff_txt = Path(args.diff_file).read_text(encoding="utf-8", errors="replace")
    ok_safe, reason_safe = bctl._validate_safe_unified_diff(diff_txt)
    crit = bc.critique_bounty_patch(args.spec or "", diff_txt)
    passed = ok_safe and bool(crit["passed"])
    payload = {
        "passed": passed,
        "opsec_diff_gate": {"ok": ok_safe, "reason": reason_safe},
        "blind_critic": crit,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        status = "PASS" if passed else "BLOCKED"
        print(f"[{status}] gate-diff `{args.diff_file}` | opsec={reason_safe} | critic_issues={len(crit['issues'])}")
        for iss in crit["issues"]:
            print(f"  - {iss}")
    return 0 if passed else 1


def cmd_audit_code(args: argparse.Namespace) -> int:
    _add_skill_paths()
    import blind_critic as bc
    import web3_systems_auditor as aud

    scan = aud.scan_target(args.target, max_findings=args.max_findings)
    with tempfile.TemporaryDirectory(prefix="bastion_ac_") as _td:
        ref = bc.refute_scan_report(scan, args.target, db_path=Path(_td) / "ephemeral.db")
    sarif_doc = findings_to_sarif(ref["survived"])
    if args.sarif:
        Path(args.sarif).write_text(json.dumps(sarif_doc, indent=2) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps({"scan": scan, "refutation": ref}, indent=2))
    else:
        print(
            f"[AUDIT-CODE] target={args.target} files={scan['files_scanned']} | "
            f"raw={scan['total_findings']} -> survived={ref['survived_count']} (refuted_fp={ref['refuted_count']})"
        )
        for f in ref["survived"][:15]:
            print(f"  - [{f['severity']} | {f['rule_id']}] {f['file']}:{f['line']} ({f['cwe']})")
        if args.sarif:
            print(f"SARIF 2.1.0 written to: {args.sarif}")
    return 1 if (args.fail_on_findings and ref["survived_count"] > 0) else 0


def cmd_funnel(args: argparse.Namespace) -> int:
    db = Path(args.db)
    with UnifiedFunnel(db) as f:
        if args.funnel_cmd == "add":
            rec = f.upsert_lead(
                lead_id=args.lead_id,
                track=args.track,
                target=args.target,
                platform=args.platform,
                status=args.status,
                hours_spent=args.hours,
                token_cost_eur=args.cost_eur,
                expected_eur=args.expected_eur,
                paid_eur=args.paid_eur,
                tax_note=args.tax_note,
                notes=args.notes,
            )
            print(json.dumps(rec, indent=2))
            return 0
        if args.funnel_cmd == "followups":
            due = f.due_followups()
            print(json.dumps(due, indent=2) if args.json else f"Due follow-ups ({len(due)}): {[d['lead_id'] for d in due]}")
            return 0
        if args.funnel_cmd == "export-csv":
            out = f.export_csv(args.out)
            print(f"Exported unified funnel CSV (0600): {out}")
            return 0
        rep = f.weekly_report(days=args.days)
        print(json.dumps(rep, indent=2) if args.json else format_weekly_report(rep))
        return 0


def cmd_scope(args: argparse.Namespace) -> int:
    sg = ProgramScopeGuard(Path(args.registry))
    if args.scope_cmd == "register":
        rec = sg.register_program(
            program_id=args.program_id,
            platform=args.platform,
            in_scope_assets=args.in_scope,
            out_of_scope_assets=args.out_of_scope,
            safe_harbor=not args.no_safe_harbor,
            client_roe_ref=args.roe_ref,
            deployed_only=args.deployed_only,
            nda_no_external_llm=args.nda_no_external_llm,
        )
        print(json.dumps(rec, indent=2))
        return 0
    if args.scope_cmd == "check":
        try:
            res = sg.assert_action_authorized(
                program_id=args.program_id,
                target=args.target,
                action=args.action,
                target_is_deployed=not args.unreleased_head,
                uses_external_llm=args.uses_external_llm,
            )
            print(json.dumps(res, indent=2))
            return 0
        except PermissionError as exc:
            print(f"BLOCKED: {exc}", file=sys.stderr)
            return 1
    print(json.dumps(sg.list_programs(), indent=2))
    return 0


def cmd_doctor(_args: argparse.Namespace) -> int:
    killed, kreason = is_kill_switch_active()
    print(f"BastionLab Doctor v{__version__} | kill_switch={killed} ({kreason})")
    rc = 0
    for script in ("scripts/audit_release.py", "scripts/validate_compose.py"):
        sp = REPO_ROOT / script
        if sp.is_file():
            r = subprocess.run([sys.executable, "-B", str(sp)], capture_output=True, text=True)
            print((r.stdout or r.stderr).strip())
            if r.returncode != 0:
                rc = 1
    return rc


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="bastion", description="BastionLab Zero-Trust Security & Unit-Economics CLI")
    ap.add_argument("--version", action="version", version=f"bastionlab {__version__}")
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("demo", help="Run 15s offline zero-key security verification demo")
    sub.add_parser("doctor", help="Run OpSec, Compose/Seccomp & Kill-Switch health audit")

    p_gd = sub.add_parser("gate-diff", help="Fail-closed AI-PR diff gate (OpSec + Blind Critic)")
    p_gd.add_argument("diff_file")
    p_gd.add_argument("--spec", default="")
    p_gd.add_argument("--json", action="store_true")

    p_ac = sub.add_parser("audit-code", help="SAST + Blind Auto-Refutation + optional SARIF 2.1.0 output")
    p_ac.add_argument("target")
    p_ac.add_argument("--max-findings", type=int, default=40)
    p_ac.add_argument("--sarif", default="")
    p_ac.add_argument("--fail-on-findings", action="store_true")
    p_ac.add_argument("--json", action="store_true")

    p_fn = sub.add_parser("funnel", help="Unified lead -> action -> EUR/h funnel ledger")
    p_fn.add_argument("--db", default=str(DEFAULT_STATE_DIR / "funnel.db"))
    fn_sub = p_fn.add_subparsers(dest="funnel_cmd")
    p_fa = fn_sub.add_parser("add")
    p_fa.add_argument("lead_id")
    p_fa.add_argument("--track", required=True, choices=("pitch", "bounty", "contest", "contract"))
    p_fa.add_argument("--target", required=True)
    p_fa.add_argument("--platform", default="")
    p_fa.add_argument("--status", default="discovered")
    p_fa.add_argument("--hours", type=float, default=0.0)
    p_fa.add_argument("--cost-eur", type=float, default=0.0)
    p_fa.add_argument("--expected-eur", type=float, default=0.0)
    p_fa.add_argument("--paid-eur", type=float, default=0.0)
    p_fa.add_argument("--tax-note", default="")
    p_fa.add_argument("--notes", default="")
    p_fw = fn_sub.add_parser("weekly")
    p_fw.add_argument("--days", type=int, default=30)
    p_fw.add_argument("--json", action="store_true")
    p_ff = fn_sub.add_parser("followups")
    p_ff.add_argument("--json", action="store_true")
    p_fe = fn_sub.add_parser("export-csv")
    p_fe.add_argument("--out", default=str(DEFAULT_STATE_DIR / "kpi_tracker.csv"))

    p_sc = sub.add_parser("scope", help="Legal Program Scope-Guard & NDA external-LLM lock")
    p_sc.add_argument("--registry", default=str(DEFAULT_STATE_DIR / "program_scopes.json"))
    sc_sub = p_sc.add_subparsers(dest="scope_cmd")
    sc_sub.add_parser("list")
    p_sr = sc_sub.add_parser("register")
    p_sr.add_argument("program_id")
    p_sr.add_argument("--platform", required=True)
    p_sr.add_argument("--in-scope", action="append", required=True)
    p_sr.add_argument("--out-of-scope", action="append", default=[])
    p_sr.add_argument("--no-safe-harbor", action="store_true")
    p_sr.add_argument("--roe-ref", default="")
    p_sr.add_argument("--deployed-only", action="store_true")
    p_sr.add_argument("--nda-no-external-llm", action="store_true")
    p_sk = sc_sub.add_parser("check")
    p_sk.add_argument("program_id")
    p_sk.add_argument("target")
    p_sk.add_argument("--action", default="passive_audit")
    p_sk.add_argument("--unreleased-head", action="store_true")
    p_sk.add_argument("--uses-external-llm", action="store_true")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.cmd == "demo":
        return cmd_demo(args)
    if args.cmd == "doctor":
        return cmd_doctor(args)
    if args.cmd == "gate-diff":
        return cmd_gate_diff(args)
    if args.cmd == "audit-code":
        return cmd_audit_code(args)
    if args.cmd == "funnel":
        return cmd_funnel(args)
    if args.cmd == "scope":
        return cmd_scope(args)
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
