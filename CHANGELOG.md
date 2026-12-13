# Changelog

All notable changes to **BastionLab** are documented in this file.

## [1.0.0] - 2026-12-13

### Architecture & Decoupling
- Removed operator-specific personal workflows from the public repository, leaving a clean neutral plugin template (`plugins.example/example-plugin/`) and `scripts/export_private_ops.sh`.
- Disabled `segfault_bridge` RPC endpoints by default behind `SEGFAULT_BRIDGE_ENABLED=false` (returns HTTP 403 unless explicitly enabled).
- Reframed the Redis/Lua modulation subsystem as the **Closed-Loop Execution & Effort Controller (Backoff / Reasoning-Escalation PID)** with explicit ablation toggle `EXECUTION_CONTROLLER_ENABLED=false` (deterministic baseline default).

### High-ROI Security & Audit Workflow Upgrades
- **PoC-Only Alert Gate & Commit-Diff Hunter** (`skills/purple-apt/scripts/poc_commit_hunter.py`): scans fresh commit diffs + 1-hop callees and enforces fail-closed PoC verification inside the isolated worker before alerting.
- **Heuristic Call-Graph Pre-Filter** (`skills/ast-hunter/scripts/callgraph_slicer.py`): zero-dependency lexical/block `entry -> sink` pre-filter for Rust/Anchor, C/C++, Solidity, Go, and Python (intended to complement Semgrep/CodeQL/SCIP).
- **External AI-Agent / MCP Security Assessment & Client Report Generator** (`skills/web-inspector/scripts/external_audit_report.py`): generates `0600` CISO-ready Markdown + HTML (CDP PDF-ready) reports with Executive Summary, redacted PoCs, and Sigma/Suricata detection rules.
- **High-Barrier Systems/Web3 Radar & 5-Line Sniper Dossier** (`skills/night-bounty/scripts/high_barrier_radar.py`): focuses strictly on high-barrier Rust/Solana/C/C++/Go targets with zero bot crowding.

### Security & Trust-Boundary Hardening
- **Strict `L0..L3` Data-Taint Quarantine:** Enforced `L0_EXTERNAL` / `L1_UNTRUSTED_REPO` / `L2_VERIFIED_BUILD` / `L3_OPERATOR` across `dedup_engine.py`, `dream_consolidator.py`, and `working_memory.py`; untrusted consolidated items are quarantined to read-only `memory/OBSERVATIONS.md` (`0600`) and blocked from `MEMORY.md` or `/evolve`. Added `check_lethal_trifecta()` guard.
- **NUL-Delimited `-z` Git Diff Allowlist Gate:** Added `parse_git_numstat_z`, `parse_git_raw_z`, and `validate_patch_allowlist_z` in `skills/night-bounty/scripts/bounty_ctl.py` rejecting symlinks (`120000`), submodules (`160000`), `.git/`, `.github/workflows/`, traversal, binary diffs, oversized lockfile churn, and disallowed extensions.
- **Blind Adversarial Critic (3 Critical Gates):** Added `skills/self-modify/scripts/blind_critic.py` (locked in `evolve_manager.FORBIDDEN_TARGETS`) gating `/bounty approve`, `/purple` auto-refutation, and `/evolve` Red-Team AST diff auditing.
- **`Self-Evolution 2.0` Proposal-Only Lock:** Enforced `EVOLVE_MODE=proposal_only` default, constant-time `EVOLVE_APPROVE_TOKEN` verification, and mandatory `scripts/replay_harness.py --ci` regression gate prior to apply.
- **Zero-`eval()` Production Invariant:** Replaced `eval()` in `re_workbench.py` with an AST-only allowlisted BitVector evaluator (`_safe_eval_bv_expr`) and locked zero `eval`/`exec`/`os.system`/`pickle`/`shell=True` across production code in `[CI-14]`.
- **Container & Seccomp Hardening:** Enforced `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `cpus`/`mem_limit`/`pids_limit`, hardened `tmpfs`, and custom `security/seccomp-{worker,browser}.json` profiles verified by `scripts/validate_compose.py`.
- **Allowlist-Gated Differential API Policy Verifier:** Added `skills/web-inspector/scripts/api_policy_diff.py` with fail-closed allowlist enforcement, dynamic JSON/header normalization, redacted `0600` reports, Phase-1 DB evidence links, and Suricata/Sigma rule synthesis.

### Economics, Replay & Verification
- Added `core_extensions/kpi_ledger.py` and `scripts/kpi_report.py` with per-task spend ceilings (`MAX_TASK_SPEND_EUR=1.50`), per-SHA retry caps (`MAX_AUTONOMOUS_RETRIES_PER_SHA=2`), zero-token bot pre-filtering, and `pid_on` vs `baseline` unit-economics reporting.
- Added `scripts/replay_harness.py` with 3 sanitized golden fixtures (`tests/fixtures/replay/*.json`) verifying deterministic `req_sha256 -> resp_sha256` replay and zero secret leakage at 0 LLM tokens.
- Added property-based trust-boundary fuzzing (`tests/test_fuzz_trust_boundaries.py`, Hypothesis + seeded stdlib fallback) and hardened `.github/workflows/ci.yml` with automated matrix summary publishing.
