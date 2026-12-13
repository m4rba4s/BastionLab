# BastionLab Threat Model (`THREAT_MODEL.md`)

## 1. Protected Assets
1. **Operator Credentials & Vaults:** LLM API keys, GitHub tokens, Telegram bot token, and internal 256-bit sidecar IPC secrets (`0600`).
2. **Trusted Agent Directives & Memory:** `MEMORY.md`, system prompts, and self-modification (`proposals/`) boundaries.
3. **Host OS & LAN Perimeter:** Host filesystem, local RFC1918 network, Tailscale CGNAT (`100.64.0.0/10`), and Docker host gateway.
4. **Legal & Client Confidentiality:** Authorized program scope boundaries, Safe Harbor / Rules-of-Engagement constraints, and client NDA zero-external-LLM guarantees.

## 2. Threat Actors & Entry Surfaces
- **T1 — Malicious Repository / Build Script:** Untrusted `build.rs`, `setup.py`, `package.json`, git hooks, symlinks, or submodules inside cloned third-party targets.
- **T2 — Indirect Prompt Injection:** Adversarial payloads embedded in GitHub issues, PR reviews, web DOMs, or HTTP responses attempting to pivot into tool calls or second-order memory poisoning.
- **T3 — Compromised Execution Sidecar (`V1`–`V6`):** A compromised `bounty-worker`, `aegis-browser`, or `synapse-redis` returning malicious diffs, oversized HTTP bodies, malformed RESP2 frames, decompression bombs, or path-traversal IDs.
- **T4 — Accidental Scope / NDA Violation:** Out-of-scope network probing, testing unreleased branches on deployed-only programs, or leaking NDA client artifacts to third-party LLM APIs.
- **T5 — Runaway Automation / Cost Burn:** Infinite retry loops, bot-comment storms, or unapproved destructive actions (`force-push`, external PRs, email sends).

## 3. Enforced Controls

| Boundary | Control | Enforcement Module |
| :--- | :--- | :--- |
| **Legal Scope & NDA** | Fail-closed `ProgramScopeGuard` (Safe Harbor/RoE, in/out-of-scope, `deployed_only`, `nda_no_external_llm`) + `BASTION_KILL_SWITCH` | `bastion/program_scope.py` |
| **Memory & Taint (`L0`–`L3`)** | Untrusted `L0`/`L1` consolidated data quarantined to read-only `OBSERVATIONS.md`; blocked from `MEMORY.md` & `/evolve`; Lethal Trifecta guard | `skills/synapse-insight/scripts/{dedup_engine,dream_consolidator}.py`, `core_extensions/working_memory.py` |
| **Patch & AI-PR Gate (`V1`)** | NUL-delimited `-z` Git diff allowlist (`120000`/`160000`/`.git/`/`.github/workflows/`/binary/lockfile blocks) + Blind Critic Gate 1 | `skills/night-bounty/scripts/bounty_ctl.py`, `skills/self-modify/scripts/blind_critic.py` |
| **Runtime Containment** | `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges:true`, custom `security/seccomp-{worker,browser}.json`, container-netns `nftables` egress drop, `O_NOFOLLOW` RPC file I/O | `docker-compose*.yml`, `bounty_worker/workerd.py`, `scripts/validate_compose.py` |
| **Static Safety Invariant** | CI-locked zero `eval()` / `exec()` / `os.system()` / `pickle.load(s)` / bare `except:` / `shell=True` in production code | `tests/ci_smoke_suite.py` (`[CI-14]`) |
| **Human-in-the-Loop** | `EVOLVE_MODE=proposal_only` default + constant-time `EVOLVE_APPROVE_TOKEN` + mandatory offline replay gate; explicit approval before irreversible external actions | `skills/self-modify/scripts/evolve_manager.py`, `scripts/replay_harness.py` |

## 4. Explicit Non-Goals & Residual Risks
- **Shared Host Linux Kernel:** Standard Docker containers share the host kernel; for hostile untrusted binaries requiring hardware isolation, deploy untrusted sidecars under rootless Podman, gVisor (`runsc`), or Kata/Firecracker microVMs.
- **No Automated Exploit Submission:** BastionLab never submits advisories, PRs, or outreach automatically without explicit human review and approval.
- **Heuristic Static Analysis Limits:** `callgraph_slicer.py` and `web3_systems_auditor.py` are zero-dependency fast pre-filters, not full compiler frontends; pair with Semgrep, CodeQL, `cargo-fuzz`, or Foundry for deep semantic coverage.
