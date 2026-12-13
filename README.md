# BastionLab `v1.0.0`

**Zero-Trust Multi-Container Autonomous Security Research & Verification Runtime**

[![CI & OpSec Gate](https://github.com/m4rba4s/BastionLab/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/BastionLab/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/Release-v1.0.0-0f172a?style=flat-square)](CHANGELOG.md)
[![Sandbox](https://img.shields.io/badge/Sandbox-nftables%20%2B%20seccomp%20%2B%20RO%20RootFS-16a34a?style=flat-square)](SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-eab308?style=flat-square)](LICENSE)

BastionLab is an open-source **Zero-Trust Security Verification, Legal Scope-Guard & Multi-Container Containment Toolkit** for AI agents, MCP servers, and systems security workflows.

- **Try it in 15 seconds (0 API keys, 0 Docker, 0 Telegram):**
  ```bash
  git clone https://github.com/m4rba4s/BastionLab.git && cd BastionLab
  python3 -m bastion demo          # Offline walkthrough: AI-PR diff gate, SAST+Refutation+SARIF, Scope-Guard, API diff
  python3 -m bastion doctor        # OpSec, Compose/Seccomp & Kill-Switch audit
  ```
- **Standalone CLI (`pip install -e .` -> `bastion`):**
  - `bastion gate-diff <patch.diff>` — fail-closed AI-PR gate (`-z` allowlist + Blind Critic)
  - `bastion audit-code <path> --sarif out.sarif` — SAST + Blind Auto-Refutation + GitHub SARIF 2.1.0
  - `bastion scope register|check|list` — fail-closed legal Safe Harbor / RoE / `deployed_only` / NDA no-external-LLM guard (`BASTION_KILL_SWITCH`)
  - `bastion funnel add|weekly|followups|export-csv` — unified `lead -> action -> outcome -> EUR/h` tracker
- **Full Multi-Container Containment Runtime:** isolates untrusted builds and browsers behind `SELinux :Z`, `read_only: true`, `cap_drop: [ALL]`, custom seccomp profiles, container-netns `nftables`, `L0..L3` data-taint quarantine, and offline content-addressed RPC replay. See [`THREAT_MODEL.md`](THREAT_MODEL.md) and [`SECURITY.md`](SECURITY.md).

---

## Threat Model Matrix

| Attack Vector | Enforcement Layer | Verification Test |
| :--- | :--- | :--- |
| **Second-Order Memory Poisoning** (`L0`/`L1` external data promoted to trusted directives) | `L0_EXTERNAL` / `L1_UNTRUSTED_REPO` / `L2_VERIFIED_BUILD` / `L3_OPERATOR` lattice; untrusted clusters quarantined to read-only `OBSERVATIONS.md`; `assert_not_tainted_memory_write()` blocks `MEMORY.md` & `/evolve` | `tests/ci_smoke_suite.py` (`[CI-19]`), `tests/test_fuzz_trust_boundaries.py` |
| **Malicious Patch / Symlink / Git-Hook Injection (`V1`)** | NUL-delimited `-z` Git diff allowlist (`validate_patch_allowlist_z` in `bounty_ctl.py`) blocking `120000`/`160000` modes, `.git/`, `.github/workflows/`, traversal, binaries & lockfile bloat + Blind Critic Gate 1 | `tests/ci_smoke_suite.py` (`[CI-2]`, `[CI-21]`), `tests/test_fuzz_trust_boundaries.py` |
| **Prompt-Injection Tag Breakout (`V2`) & Lethal Trifecta** | Escaped `<untrusted_*>` delimiters across worker/browser/GitHub/proxy outputs + `check_lethal_trifecta()` guard | `tests/ci_smoke_suite.py` (`[CI-6]`), `tests/proxy_inspector_vv_suite.py` |
| **Sidecar OOM / Malicious RESP2 Framing (`V3`, `V4`)** | Bounded streaming HTTP reads (`2 MB` JSON cap) + RESP2 line/bulk/array/depth caps in `core_extensions/synapse_redis.py` | `tests/trust_boundary_suite.py`, `tests/test_fuzz_trust_boundaries.py` |
| **Unauthorized Self-Mutation (`/evolve`)** | `EVOLVE_MODE=proposal_only` default, `FORBIDDEN_TARGETS` kernel lock, constant-time `EVOLVE_APPROVE_TOKEN`, Blind Critic Red-Team AST Audit, mandatory `replay_harness.py --ci` gate | `tests/ci_smoke_suite.py` (`[CI-10]`, `[CI-21]`) |
| **Dynamic Code Execution / Python Sandbox Escape** | CI-locked zero-`eval()` / zero-`exec()` / zero-`shell=True` production invariant (`[CI-14]`), AST-only SMT evaluator in `re_workbench.py` | `tests/ci_smoke_suite.py` (`[CI-14]`) |
| **Container Escape & LAN Pivot** | `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`, custom `security/seccomp-{worker,browser}.json`, container-netns `nftables` egress drop (RFC1918/LAN/Tailscale), `O_NOFOLLOW` file I/O | `scripts/validate_compose.py`, `tests/worker_vv_suite.py` |
| **Telegram Impersonation / Unauthorized Egress** | 2FA `numeric_id\|username` (AND) binding, pre-queue bot/channel drop, group auto-leave, outbound `chat_id` lock | `tests/telegram_lockdown_suite.py`, `tests/test_fuzz_trust_boundaries.py` |
| **Runaway LLM Spend / Bot-Loop Burn** | Per-task spend cap (`MAX_TASK_SPEND_EUR=1.50`), per-SHA retry cap (`MAX_AUTONOMOUS_RETRIES_PER_SHA=2`), zero-token bot pre-filter (`kpi_ledger.py`), Closed-Loop Execution & Effort Controller (`EXECUTION_CONTROLLER_ENABLED`) | `scripts/kpi_report.py --smoke`, `scripts/replay_harness.py --ci` |

---

## Architecture & Trust Boundaries

```mermaid
flowchart TB
    OP["Operator (Telegram 2FA id|username)"] -->|Long-Polling + Explicit Approval| CORE

    subgraph CORE_BOX["Core Runtime (nanobot | RO RootFS, cap_drop ALL, no-new-privileges)"]
        CORE["Core Agent + Zero-Token Cron Fast-Path"]
        CTRL["Closed-Loop Execution & Effort Controller<br/>(EXECUTION_CONTROLLER_ENABLED=false default)"]
        TAINT["L0..L3 Data Taint & Quarantine<br/>(L0/L1 -> OBSERVATIONS.md | L2/L3 -> MEMORY.md)"]
        CRITIC["Blind Adversarial Critic + EVOLVE_MODE=proposal_only"]
        KPI["KPI & Cost Circuit Breakers + RPC Replay Log (SQLite 0600)"]
    end

    CORE <-->|"botz-synapse-ipc (internal: true)<br/>RESP2 Caps (V4) + 256-bit AUTH"| REDIS["synapse-redis<br/>(Redis 7.4, RO RootFS, 11 Admin Cmds Disabled)"]
    CORE <-->|"botz-browser-ipc (internal: true)<br/>X-Browser-Token + V2/V3/V5"| BROWSER["aegis-browser<br/>(Patchright + seccomp-browser.json + ScopeGuard)"]
    CORE <-->|"botz-worker-ipc (internal: true)<br/>X-Worker-Token + V1/V2/V3/V6 + -z Diff Gate"| WORKER["bounty-builder-sandbox<br/>(Fedora 44, UID 1000, seccomp-worker.json, nftables)"]

    BROWSER -->|"botz-browser-egress (SSRF-Filtered)"| WEB["Public Web / Allowlisted Targets"]
    WORKER -->|"botz-worker-egress (RFC1918/LAN/Tailscale DROPPED)"| GIT["GitHub / Package Registries"]
```

---

## Core Modules & Commercial Security Capabilities

- **Core Public Runtime (`v1.0.0`):** Multi-container isolation, `core_extensions/`, `bounty_worker/`, `browser_sandbox/`, and security verification skills:
  - **PoC-Only Alert Gate & Fresh Commit-Diff Hunter** (`skills/purple-apt/scripts/poc_commit_hunter.py`): scans fresh Git diffs + 1-hop callees on Rust/Solana/C/C++/Solidity repos and blocks operator alerts unless a compiled PoC reproduces an invariant break in the isolated worker.
  - **Heuristic Call-Graph Pre-Filter** (`skills/ast-hunter/scripts/callgraph_slicer.py`): zero-dependency lexical/block slicer extracting candidate `entry -> sink` chains across Rust/Anchor, C/C++, Solidity, Go, and Python (pair with Semgrep, CodeQL, or SCIP for full trait/macro/type resolution).
  - **External AI-Agent / MCP Security Assessment & Client Report Generator** (`skills/web-inspector/scripts/external_audit_report.py`): aggregates allowlisted API authorization, prompt-injection, and Lethal Trifecta findings into a `0600` CISO Executive Summary + Technical Findings Markdown/HTML bundle (CDP PDF-ready) with Sigma/Suricata rules.
  - **High-Barrier Systems/Web3 Radar & 5-Line Sniper Dossier** (`skills/night-bounty/scripts/high_barrier_radar.py`): filters strictly for high-barrier Rust/Solana/C/C++/Go audits and zero-PR bounties (`>= $300` OSS / `>= $10k` Immunefi / `>= $25k` contests).
- **Clean Plugin Boundary (`plugins.example/`):** Contains only a neutral template (`plugins.example/example-plugin/`) plus `scripts/export_private_ops.sh` for keeping operator-specific workflows strictly outside the public repository.

---

## Clean-Room Quick Start & Verification

```bash
git clone https://github.com/m4rba4s/BastionLab.git
cd BastionLab

# 1. Zero-container, zero-token verification suite
python3 -B scripts/audit_release.py
python3 -B scripts/validate_compose.py
python3 -B tests/ci_smoke_suite.py
python3 -B tests/test_segfault_bridge.py
python3 -B tests/test_fuzz_trust_boundaries.py
python3 -B scripts/replay_harness.py --ci
python3 -B scripts/kpi_report.py --smoke

# 2. Configure credentials & fail-closed guardrails
cp .env.example .env && chmod 600 .env
# Edit .env: set GEMINI_API_KEY, TELEGRAM_BOT_TOKEN, TELEGRAM_USER_ID, TELEGRAM_USERNAME

# 3. Bootstrap 256-bit internal IPC tokens (0600) and launch isolated containers
./scripts/bootstrap.sh
```

See [`SECURITY.md`](SECURITY.md) for full containment boundaries and residual host-level risks, and [`CHANGELOG.md`](CHANGELOG.md) for `v1.0.0` release notes.

---

## License

Released under the [MIT License](LICENSE).
