# 🏰 BastionLab

**Defense-in-Depth Multi-Container Autonomous Security & Cognitive R&D Laboratory**

[![CI & OpSec Gate](https://github.com/m4rba4s/BastionLab/actions/workflows/ci.yml/badge.svg)](https://github.com/m4rba4s/BastionLab/actions/workflows/ci.yml)
[![Architecture](https://img.shields.io/badge/Architecture-4--Container%20Isolated%20Stack-0f172a?style=flat-square)](#architecture)
[![Sandbox](https://img.shields.io/badge/Sandbox-nftables%20%2B%20RO%20RootFS%20%2B%20SELinux%20:Z-16a34a?style=flat-square)](#security--trust-boundaries)
[![Cognitive Bus](https://img.shields.io/badge/Cognitive%20Bus-Redis%20Lua%20%2B%20NetworkX%20ABC-2563eb?style=flat-square)](#1-cognitive--affective-engine-synapse-redis--affect-pid)
[![Self-Tests](https://img.shields.io/badge/Self--Tests-94%2F94%20PASS-059669?style=flat-square)](#measured-verification--stress-benchmarks)
[![License: MIT](https://img.shields.io/badge/License-MIT-eab308?style=flat-square)](LICENSE)

> **BastionLab** is an experimental, self-hosted multi-container laboratory for **autonomous security research, Web3 & systems auditing (Solidity, Solana/Anchor, Rust, C/C++, Go, eBPF, RE/Z3), detection engineering (Sigma, YARA, Suricata, eBPF), bug-bounty workflows, and cross-domain R&D synthesis** — combining container isolation, kernel-level egress filtering, adversarial Sidecar-to-Core RPC trust boundaries, single-owner Telegram ingress/egress lockdown, real-time GitHub Notifications & CI error triage, zero-token cron execution, anti-amnesia deterministic operational state injection, an experimental Redis-backed affective controller, and automated GitHub Actions OpSec CI.

---

## Architecture

Untrusted execution capabilities (browser automation, third-party repo compilation/testing, and cognitive state) are split into dedicated sidecars with **no shared volumes** (`SELinux :Z`), **no exposed host ports**, and **segregated internal-only Docker IPC bridges**:

```mermaid
flowchart LR
    OP["Single Owner (Telegram 2FA id|handle)"] -->|Outbound Long-Polling + Silent-Drop Wall| CORE["nanobot Core<br/>(Python 3.12 + Z3 + Tree-sitter + Zig CC)"]

    CORE <-->|"botz-synapse-ipc (internal: true)<br/>RESP2 + Lua + 256-bit AUTH"| REDIS["synapse-redis<br/>(Redis 7.4 Alpine, RO RootFS,<br/>11 Admin Cmds Disabled)"]
    CORE <-->|"botz-browser-ipc (internal: true)<br/>HTTP RPC + X-Browser-Token"| BROWSER["aegis-browser<br/>(Patchright + Xvfb, RO RootFS,<br/>DNS-Rebind & Two-Phase Lock)"]
    CORE <-->|"botz-worker-ipc (internal: true)<br/>HTTP RPC + X-Worker-Token"| WORKER["bounty-builder-sandbox<br/>(Fedora 44, UID 1000 builder,<br/>Rust/Clang/Go/Node/Pytest)"]

    BROWSER -->|"botz-browser-egress<br/>(SSRF-Filtered Public Web)"| WEB["Public Web / ATS Portals"]
    WORKER -->|"botz-worker-egress<br/>(nftables: RFC1918/LAN/Host-GW/Tailscale DROPPED)"| GIT["GitHub / crates.io / PyPI"]
```

---

## Key Components

### 1. Cognitive & Affective Engine (`Synapse-Redis` + Affect PID + Live Ground Truth)
Rather than treating agent state as decorative prompt text, BastionLab models 4 continuous-time control variables (`boredom`, `excitement`, `anger`, `happiness` $\in [0, 1]$) atomically inside Redis via Lua exponential decay:

$$E_i(t) = \operatorname{clamp}_{[0, 1]}\!\left(E_i(t_0)\,e^{-\lambda_i \Delta t} + \Delta I_i\right)$$

Discrete turn-delta signature tracking prevents sliding-window integral windup, and control states directly modulate execution:
- **`Anger >= 0.60` (`ANGER_PIVOT`)**: Caps `max_iterations` (`25 -> 10`) and enforces a strategy pivot to break repetitive tool-failure loops; active recovery damping releases the cap after clean tool execution.
- **`Excitement >= 0.68` (`EXCITEMENT_FLOW`)**: Elevates reasoning effort on the default model tier without escalating to expensive flagship models.
- **`Boredom >= 0.60` (`SERENDIPITY_MODE`)**: Triggers a zero-token background associative scan.
- **Deterministic Anti-Amnesia State (`core_extensions/context.py` + `working_memory.py`)**: Injects a `< 1 ms`, zero-token `[LIVE OPERATIONAL GROUND TRUTH]` snapshot on every turn directly from disk (submitted PR ledger, PR review & CI error inbox, active builder sandboxes, fresh radar leads, pinned cross-model directives) — preventing post-compaction hallucinations across session resets or model switches.
- **0.8 µs Graceful Fallback**: If `synapse-redis` is unreachable, [`synapse_redis.py`](core_extensions/synapse_redis.py) trips a 5-second negative circuit breaker and degrades transparently to pure-Python local decay ($\Delta_{\max} = 0.000000$ parity).

### 2. Zero-Token Cron Fast-Path, Budget Circuit Breaker & Quota Self-Healing
- **Fail-Closed Zero-Token Cron Execution (`core_extensions/agent_loop.py`)**: Scheduled maintenance/discovery jobs invoking allowlisted scripts strictly inside `<workspace>/skills/` execute directly via `create_subprocess_exec` (zero shell, zero LLM tokens) — saving `~1M+` background tokens/day.
- **Hard Per-Turn Token & Cost Circuit Breaker (`core_extensions/agent_runner.py`)**: Enforces tier-aware deterministic input-token and EUR spend ceilings per turn (`stop_reason="cost_guard_triggered"`) with `[XX%]` live step telemetry (`agent_progress_hook.py`) and self-paced autonomous continuation slices for multi-step builds.
- **Billing & Quota Resilience (`key_tier.py`, `quota_doctor.py`, `fallback_provider.py`)**: Hot-swappable `Free Tier <-> Paid Tier` API key vault, `0 ms` skip for `limit: 0` Free-Tier-locked endpoints, automatic `HTTP 402/429` failover (`402 Auto-Shield`), and exception secret redaction.

### 3. Isolated Fedora 44 Polyglot Builder (`bounty_worker/` + `/worker`)
- Native **Fedora 44** build environment (`rustc/cargo`, `clang/lld`, `gcc`, `cmake/ninja`, `go`, `python3/pytest`, `nodejs/npm`, `ripgrep`) running all build/test jobs under unprivileged `builder` (`uid=1000`, `CapEff=0`, `read_only: true` rootfs, `RLIMIT_FSIZE=256MB`, `RLIMIT_CORE=0`, `killpg` timeout reaping).
- **Worker-First Heavy Repo Staging & Reputation/OpSec Diff Gate**: `/bounty stage` clones heavy monorepos directly into `bounty-builder-sandbox`, while `bounty_ctl.py` enforces an unconditional diff gate blocking symlinks, `.git/hooks`, C-quoted octal paths, binary patches, sandbox wrapper artifacts, leaked credentials, and >300-line lockfile churn.
- **Container-NetNS `nftables` Egress Firewall**: Drops outbound traffic from `uid=1000` to RFC1918 LAN, Docker bridge/host gateways, Tailscale CGNAT (`100.64.0.0/10`), and local `workerd` RPC (`127.0.0.0/8:18798`), while allowing public package registries and unit-test loopback servers.
- **TOCTOU Symlink Defense**: Rejects symlink path components and opens RPC file I/O strictly with `O_NOFOLLOW` + `S_ISREG`.

### 4. Purple-APT Triad, Smart GitHub Intelligence & Security Engineering (`skills/` + `/purple` + `/gh`)
- **Unified Purple-APT Triad (`skills/purple-apt/` + `/purple`)**: Zero-token security engineering command center combining:
  - **Web3 & Systems Audit Contest + CISA KEV Radar (`contest_kev_radar.py`)**: Tracks active USDC audit pools (`Sherlock`, `Code4rena`) alongside live CISA Known Exploited Vulnerabilities (`KEV`).
  - **Multi-Language SAST & Invariant Scanner (`web3_systems_auditor.py`)**: High-signal static auditing across **Solidity**, **Solana/Anchor (Rust)**, **C/C++**, **Rust**, **Go**, **Python**, and **TypeScript** with `nonReentrant`, `SafeLoader`, and Foundry `.t.sol` false-positive shields.
  - **Blue/DFIR Detection Forge (`detection_forge.py`)**: Synthesizes `0700` bundles containing **Sigma YAML**, **YARA** (with ELF SHA-256 & string enrichment), **Suricata IDS**, and **Linux Kernel eBPF (`bpftrace`)** sensors mapped to MITRE ATT&CK v16.
  - **Headless ELF Decompiler (`elf-reverser/scripts/re_workbench.py`)**: Extracts `PIE/NX/RELRO/Canary` hardening posture, risky sink call-graphs, and x86_64 pseudo-C alongside Keystone/Capstone/Unicorn/Z3.
- **Real-Time GitHub Inbox, CI Error Extractor & First-Mover Claim Engine (`gh_smart_bounty.py`, `gh_ci_scout.py`, `github_monitor.py`, `expensify_sniper.py` + `/gh`)**: Polls `/notifications` every 5m via `If-Modified-Since` (`HTTP 304` = `0` rate-limit cost), pinpoints matching repository source/test files via Git-Trees API before staging, drafts protocol-aware claims (`/attempt`, `/try`, `## Proposal`) behind OpSec/Reputation gates, and extracts exact failing GitHub Actions step + compiler/test tracebacks into `<untrusted_github_doc>` dossiers.

### 5. Anti-Detect Browser Sandbox & Targeted ATS Pipeline (`browser_sandbox/` + `/browse`)
- Isolated **Patchright + Xvfb** sidecar (`~47 MB` hibernated RSS) with post-connect `response.server_addr()` DNS-rebinding checks, WebRTC UDP leak mitigation, hidden prompt-injection DOM stripping, native Cloudflare Turnstile click + OTP noVNC fallback (`HTTP 428`), honest post-submit verification (`HTTP 422` on validation failure), and offline Chromium CDP PDF rendering (`/v1/render_pdf`).

---

## Security & Trust Boundaries

See [`SECURITY.md`](SECURITY.md) for the full containment architecture, **Sidecar-to-Core RPC hardening (`V1`–`V6`)**, **Single-Owner Telegram Lockdown**, and explicit residual trust boundaries (shared Linux kernel, Docker daemon trust, core compromise blast radius, and upstream image supply chain).

---

## Measured Verification & Stress Benchmarks

Self-tested across **10 automated zero-token V&V and CI suites (`94/94` assertions)** in [`tests/`](tests/):

| Contour | Verification Test | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **`GITHUB-CI`** | Standalone zero-container CI suite (`tests/ci_smoke_suite.py` + `scripts/audit_release.py` + `compileall` via `.github/workflows/ci.yml`) | **12/12** security, OpSec, diff-gate, sniper, pulse, alert-mirror, Self-Evolution 2.0, Purple-APT Triad & Smart GitHub Engine checks in **`< 0.5 s`** | PASS |
| **`PR-AUTONOMY`** | Autonomous GitHub PR Review Inbox, `<untrusted_github_doc>` isolation, wakeup quota gates, Reputation/OpSec diff gate, Expensify sniper & scanner FP shield (`tests/pr_review_autonomy_vv_suite.py`) | **8/8** assertions passed (`0` leaked sandbox tags, `0` Rust `fn exec` FPs) | PASS |
| **`QUOTA-HEAL`** | Free-Tier `limit: 0` `0 ms` bypass, fail-closed zero-token cron fast-path confinement, key-tier redaction (`tests/test_quota_self_healing.py`) | **8/8** assertions passed | PASS |
| **`ATS-REHYDRATE`** | ATS auto-rehydrate on `410/404`, 7-day TTL, duplicate `(company, role)` shield, zero-token approve (`tests/ats_rehydrate_and_approve_vv_suite.py`) | **7/7** assertions passed | PASS |
| **`TG-LOCKDOWN`** | Single-owner Telegram fortress (`tests/telegram_lockdown_suite.py`): 2FA `id\|username` (AND), username theft, bot pre-queue drop, group auto-leave, silent-drop, outbound `chat_id` guard, forwarded prompt barrier | **11/11** assertions passed in **`54.4 ms`** (`0` replies to strangers) | PASS |
| **`SIDECAR-TO-CORE`** | Adversarial mock compromised sidecars (`tests/trust_boundary_suite.py`): 9 malicious `git apply` diffs, tag breakouts, OOM floods, malicious RESP2 frames, 81MP decompression bomb, `bounty_id` traversal | **7/7** attack classes blocked fail-closed in **`1.82 s`** (`0` escapes) | PASS |
| **`PROXY-MEMORY`** | Proxy inspector (`tests/proxy_inspector_vv_suite.py`) + anti-amnesia working memory & bounty ledger (`tests/memory_and_bounty_vv_suite.py`) | **20/20** assertions passed (`12/12` + `8/8`) | PASS |
| **`COMBAT-STACK`** | End-to-end Redis/Affect/Worker/Browser combat, chaos & stress benchmarks (`tests/combat_vv_suite.py`, `tests/worker_vv_suite.py`): `nftables` egress drops, `O_NOFOLLOW`, `RLIMIT_FSIZE`, `0.8 µs` breaker | **21/21** assertions passed (`450 ms` 4-language parallel build) | PASS |

---

## Quick Start (Clean Clone)

```bash
git clone https://github.com/m4rba4s/BastionLab.git
cd BastionLab

# 1. Run the standalone zero-container CI & OpSec suite right away (0 Docker, 0 LLM tokens)
python3 scripts/audit_release.py
python3 tests/ci_smoke_suite.py

# 2. Configure primary credentials
cp .env.example .env && chmod 600 .env
# Edit .env and set GEMINI_API_KEY, TELEGRAM_BOT_TOKEN, TELEGRAM_USER_ID, TELEGRAM_USERNAME

# 3. Auto-generate 256-bit internal IPC tokens (0600), copy bundled skills,
#    build all containers (overlaying core_extensions/), and wire IPC bridges
./scripts/bootstrap.sh
```

---

## Attribution & License

Released under the [MIT License](LICENSE). Built to extend [`nanobot`](https://github.com/HKUDS/nanobot) with multi-container sandboxing, Redis/NetworkX cognitive primitives, and security research tooling.
