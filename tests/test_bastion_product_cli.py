#!/usr/bin/env python3
"""
Standalone Zero-Token Verification Suite for BastionLab Product CLI, Unified Funnel & Legal Scope-Guard
(`tests/test_bastion_product_cli.py`).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from bastion.cli import findings_to_sarif  # noqa: E402
from bastion.funnel import UnifiedFunnel, format_weekly_report  # noqa: E402
from bastion.program_scope import ProgramScopeGuard  # noqa: E402


def test_unified_funnel_and_csv_export() -> None:
    with tempfile.TemporaryDirectory(prefix="bastion_funnel_") as td:
        root = Path(td)
        db = root / "funnel.db"
        csv_p = root / "kpi_tracker.csv"
        with UnifiedFunnel(db) as f:
            assert (os.stat(db).st_mode & 0o777) == 0o600
            f.upsert_lead(
                lead_id="bounty:solana-vault-1",
                track="bounty",
                target="acme/solana-vault",
                platform="immunefi",
                status="paid",
                hours_spent=10.0,
                token_cost_eur=4.50,
                paid_eur=2500.0,
                tax_note="PT-IVA-exempt-B2B",
            )
            f.upsert_lead(
                lead_id="pitch:n8n",
                track="pitch",
                target="n8n Sr Security Engineer",
                platform="ashby",
                status="sent",
                hours_spent=0.25,
                followup_due="2020-01-01",
            )
            for i in range(10):
                f.upsert_lead(
                    lead_id=f"contest:cold-{i}",
                    track="contest",
                    target=f"protocol-{i}",
                    platform="cantina",
                    status="sent",
                    hours_spent=2.0,
                    token_cost_eur=0.5,
                )

            due = f.due_followups(as_of_date="2026-12-13")
            assert any(d["lead_id"] == "pitch:n8n" for d in due)

            rep = f.weekly_report(days=30)
            assert rep["by_track"]["bounty"]["verdict"] == "SCALE"
            assert rep["by_track"]["bounty"]["eur_per_hour"] == 249.55
            assert rep["by_track"]["contest"]["verdict"] == "CUT_OR_REWRITE"
            assert "CUT/REWRITE track 'contest'" in "\n".join(rep["decisions"])
            txt = format_weekly_report(rep)
            assert "UNIFIED FUNNEL REPORT" in txt

            out_csv = f.export_csv(csv_p)
            assert out_csv.is_file() and (os.stat(out_csv).st_mode & 0o777) == 0o600
            assert "bounty:solana-vault-1" in out_csv.read_text(encoding="utf-8")


def test_legal_program_scope_guard_and_kill_switch() -> None:
    with tempfile.TemporaryDirectory(prefix="bastion_scope_") as td:
        root = Path(td)
        sg = ProgramScopeGuard(root / "scopes.json")
        sg.register_program(
            program_id="immunefi_rust_dex",
            platform="immunefi",
            in_scope_assets=["*.dex.example", "https://github.com/dex/core"],
            out_of_scope_assets=["marketing.dex.example"],
            safe_harbor=True,
            deployed_only=True,
            prohibited_actions=["dos", "social_engineering"],
            known_disclosures=[{"cve_id": "CVE-2026-12345", "file_sink_key": "src/vault.rs:withdraw"}],
        )
        sg.register_program(
            program_id="client_fintech_nda",
            platform="client_roe",
            in_scope_assets=["https://api.staging.fintech.example/v1/"],
            safe_harbor=False,
            client_roe_ref="SIGNED-ROE-2026-04",
            nda_no_external_llm=True,
        )
        sg.register_program(
            program_id="unsafe_no_harbor",
            platform="hackerone",
            in_scope_assets=["app.noharbor.example"],
            safe_harbor=False,
            client_roe_ref="",
        )

        # 1. Authorized in-scope deployed target passes
        ok = sg.assert_action_authorized(
            program_id="immunefi_rust_dex",
            target="api.dex.example",
            action="passive_audit",
            target_is_deployed=True,
        )
        assert ok["authorized"] is True

        # 2. Out-of-scope override, deployed_only violation, prohibited action, missing safe harbor, NDA LLM all fail-closed
        fail_cases = [
            dict(program_id="immunefi_rust_dex", target="marketing.dex.example"),
            dict(program_id="immunefi_rust_dex", target="api.dex.example", target_is_deployed=False),
            dict(program_id="immunefi_rust_dex", target="api.dex.example", action="dos"),
            dict(program_id="unsafe_no_harbor", target="app.noharbor.example"),
            dict(program_id="client_fintech_nda", target="https://api.staging.fintech.example/v1/users", uses_external_llm=True),
            dict(program_id="unregistered_prog", target="api.dex.example"),
        ]
        for kw in fail_cases:
            blocked = False
            try:
                sg.assert_action_authorized(**kw)  # type: ignore[arg-type]
            except PermissionError:
                blocked = True
            assert blocked, f"ScopeGuard failed to block: {kw}"

        # 3. NDA local-only mode passes
        ok_nda = sg.assert_action_authorized(
            program_id="client_fintech_nda",
            target="https://api.staging.fintech.example/v1/users",
            uses_external_llm=False,
        )
        assert ok_nda["authorized"] is True and ok_nda["nda_no_external_llm"] is True

        # 4. Disclosure deduplicator catches prior CVE and file:sink match
        assert sg.check_known_disclosure(program_id="immunefi_rust_dex", cve_id="CVE-2026-12345")["duplicate"] is True
        assert sg.check_known_disclosure(program_id="immunefi_rust_dex", file_sink_key="src/vault.rs:withdraw")["duplicate"] is True
        assert sg.check_known_disclosure(program_id="immunefi_rust_dex", cve_id="CVE-2026-99999")["duplicate"] is False

        # 5. Global emergency kill-switch immediately halts even valid targets
        os.environ["BASTION_KILL_SWITCH"] = "1"
        try:
            kill_blocked = False
            try:
                sg.assert_action_authorized(program_id="immunefi_rust_dex", target="api.dex.example")
            except PermissionError as exc:
                kill_blocked = "KILL_SWITCH_ACTIVE" in str(exc)
            assert kill_blocked
        finally:
            os.environ.pop("BASTION_KILL_SWITCH", None)


def test_bastion_cli_demo_sarif_and_gate_diff() -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    r_demo = subprocess.run([sys.executable, "-B", "-m", "bastion", "demo"], capture_output=True, text=True, env=env, timeout=25)
    assert r_demo.returncode == 0, r_demo.stderr
    assert "Demo Complete" in r_demo.stdout and "verdict=BLOCKED" in r_demo.stdout

    sarif = findings_to_sarif([{"rule_id": "TEST_RULE", "severity": "CRITICAL", "file": "a.rs", "line": 7, "cwe": "CWE-78", "description": "test"}])
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 1

    with tempfile.TemporaryDirectory(prefix="bastion_cli_") as td:
        root = Path(td)
        bad_patch = root / "bad.diff"
        bad_patch.write_text(
            "--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,2 @@\n+eval(user_input)\n",
            encoding="utf-8",
        )
        r_bad = subprocess.run([sys.executable, "-B", "-m", "bastion", "gate-diff", str(bad_patch)], capture_output=True, text=True, env=env, timeout=15)
        assert r_bad.returncode == 1 and "[BLOCKED]" in r_bad.stdout

        vuln_sol = root / "Vault.sol"
        vuln_sol.write_text(
            "contract V {\n  mapping(address=>uint256) b;\n  function w() external {\n    msg.sender.call{value: b[msg.sender]}('');\n    b[msg.sender] = 0;\n  }\n}\n",
            encoding="utf-8",
        )
        sarif_out = root / "out.sarif"
        r_ac = subprocess.run(
            [sys.executable, "-B", "-m", "bastion", "audit-code", str(vuln_sol), "--sarif", str(sarif_out)],
            capture_output=True, text=True, env=env, timeout=15,
        )
        assert r_ac.returncode == 0 and sarif_out.is_file()
        parsed = json.loads(sarif_out.read_text(encoding="utf-8"))
        assert parsed["version"] == "2.1.0" and len(parsed["runs"][0]["results"]) == 1


def main() -> int:
    test_unified_funnel_and_csv_export()
    test_legal_program_scope_guard_and_kill_switch()
    test_bastion_cli_demo_sarif_and_gate_diff()
    print("✅ [BASTION PRODUCT CLI, FUNNEL, SCOPE-GUARD & SARIF SUITE] 3/3 PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
