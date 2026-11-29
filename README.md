# 🏰 BastionLab

**Defense-in-Depth Multi-Container Autonomous Security & Cognitive R&D Laboratory**

[![Architecture](https://img.shields.io/badge/Architecture-4--Container%20Isolated%20Stack-0f172a?style=flat-square)](#architecture)
[![Sandbox](https://img.shields.io/badge/Sandbox-nftables%20%2B%20RO%20RootFS%20%2B%20SELinux%20:Z-16a34a?style=flat-square)](#security--trust-boundaries)
[![Cognitive Bus](https://img.shields.io/badge/Cognitive%20Bus-Redis%20Lua%20%2B%20NetworkX%20ABC-2563eb?style=flat-square)](#1-cognitive--affective-engine-synapse-redis--affect-pid)
[![Self-Tests](https://img.shields.io/badge/Self--Tests-49%2F49%20PASS-059669?style=flat-square)](#measured-verification--stress-benchmarks)
[![License: MIT](https://img.shields.io/badge/License-MIT-eab308?style=flat-square)](LICENSE)

> **BastionLab** is an experimental, self-hosted multi-container laboratory for **autonomous security research, systems engineering (Rust, C/C++, Go, eBPF, RE/Z3), bug-bounty workflows, and cross-domain R&D synthesis** — combining container isolation, kernel-level egress filtering, adversarial Sidecar-to-Core RPC trust boundaries, single-owner Telegram ingress/egress lockdown, anti-amnesia deterministic operational state injection, an experimental Redis-backed affective controller, and reproducible zero-token security tooling.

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
- **Behavioral Adaptation (`ZINCRBY synapse:behavioral:tools`)**: Tracks tool success weights across sessions.
- **Deterministic Anti-Amnesia State (`core_extensions/context.py`)**: Injects a `< 1 ms`, zero-token `[LIVE OPERATIONAL GROUND TRUTH]` snapshot on every turn directly from disk (submitted PR ledger, active builder sandboxes, fresh radar leads, ATS count) — preventing post-compaction hallucinations even across session resets or isolated background cron runs.
- **0.8 µs Graceful Fallback**: If `synapse-redis` is unreachable, [`synapse_redis.py`](core_extensions/synapse_redis.py) trips a 5-second negative circuit breaker and degrades transparently to pure-Python local decay ($\Delta_{\max} = 0.000000$ parity).

### 2. 3-Tier Token-Gated Insight & Serendipity Funnel (`skills/synapse-insight`)
- **L0 (`0` tokens)**: Pipelined Redis Streams (`synapse:events`), `SET NX EX` deduplication, and tag indexing.
- **L1 (`0` tokens)**: Redis `SINTER` cross-pollination between portfolio tags and live opportunities + **NetworkX Swanson's ABC structural-hole bridging** (2-hop concept bridges weighted by betweenness centrality), committed via atomic ZSET staging `RENAME`.
- **L2 (Token-Gated, `score >= 0.72`)**: Synthesizes high-scoring bridges into `research/INSIGHTS.md` behind an `<untrusted_external_signal>` prompt-injection sanitization boundary.

### 3. Isolated Fedora 44 Polyglot Builder (`bounty_worker/` + `/worker`)
- Native **Fedora 44** build environment (`rustc/cargo`, `clang/lld`, `gcc`, `cmake/ninja`, `go`, `python3/pytest`, `nodejs/npm`, `ripgrep`) running all build/test jobs under unprivileged `builder` (`uid=1000`, `CapEff=0`, `read_only: true` rootfs, `RLIMIT_FSIZE=256MB`, `RLIMIT_CORE=0`, `killpg` timeout reaping).
- **Worker-First Heavy Repo Staging**: `/bounty stage` clones heavy monorepos (`> 100 MB`) directly into `bounty-builder-sandbox` (`worker_only` mode) instead of hitting Core's `/tmp` size cap, while enforcing an immutable `submitted_bounties.json` anti-duplicate ledger.
- **Container-NetNS `nftables` Egress Firewall**: Drops outbound traffic from `uid=1000` to RFC1918 LAN, Docker bridge/host gateways, Tailscale CGNAT (`100.64.0.0/10`), and local `workerd` RPC (`127.0.0.0/8:18798`), while allowing public package registries and unit-test loopback servers.
- **TOCTOU Symlink Defense**: Rejects symlink path components and opens RPC file I/O strictly with `O_NOFOLLOW` + `S_ISREG`.

### 4. Anti-Detect Browser Sandbox (`browser_sandbox/` + `/browse`)
- Isolated **Patchright + Xvfb** sidecar (`~47 MB` hibernated RSS) with post-connect `response.server_addr()` DNS-rebinding checks, WebRTC UDP leak mitigation, hidden prompt-injection DOM stripping, smart Pillow tall-screenshot photo-album slicing (`send_tg_file.py` with `40 MP` decompression-bomb fail-closed guard), and mandatory **Two-Phase Human Approval** before submitting external forms.

### 5. Zero-Token Security & RE Tooling (`skills/`)
- **`ast-hunter`**: Multi-language Tree-sitter 0-day AST pattern hunter (C/C++/Rust/Python/Go/JS).
- **`elf-reverser`**: Keystone assembler, Capstone disassembler, Unicorn CPU emulator, Z3 BitVec64 MBA deobfuscator, and C++20 entropy accelerator (`jenny_accel.cpp`).
- **`night-bounty`**: GitHub/Algora paid code-bounty radar (with anti-scam, immutable `submitted_bounties.json` anti-duplicate lock & `build.rs`/`setup.py` backdoor screening) + Huntr/OSS remote sink scanner, synced Worker-First over validated diff RPC to `bounty-builder-sandbox`.
- **`bounty-recon`**: Passive attack-surface & subdomain takeover reconnaissance.
- **Billing & Key Resilience (`key_tier.py`)**: Hot-swappable `Free Tier <-> Paid Tier` API key switcher with automatic `HTTP 402` failover (`402 Auto-Shield`) and exception secret redaction.

---

## Security & Trust Boundaries

See [`SECURITY.md`](SECURITY.md) for the full containment architecture, **Sidecar-to-Core RPC hardening (`V1`–`V6`)**, **Single-Owner Telegram Lockdown**, and explicit residual trust boundaries (shared Linux kernel, Docker daemon trust, core compromise blast radius, and upstream image supply chain).

---

## Measured Verification & Stress Benchmarks

Self-tested with 4 automated zero-token suites in [`tests/`](tests/):

| Contour | Verification Test | Measured Result | Status |
| :--- | :--- | :--- | :---: |
| **`TG-LOCKDOWN`** | Single-owner Telegram fortress (`tests/telegram_lockdown_suite.py`): 2FA `id\|username` (AND), username theft, bot pre-queue drop, `via_bot`/channel spoof, group auto-leave + `my_chat_member`, silent-drop without pairing, outbound `chat_id` guard, forwarded bot prompt barrier | **11/11** assertions passed in **`54.4 ms`** (`0` replies to strangers, `0` bot buffer allocs) | PASS |
| **`SIDECAR-TO-CORE`** | Adversarial mock compromised sidecars (`tests/trust_boundary_suite.py`): 9 malicious `git apply` diffs (symlinks/hooks/C-quoted octal `"\056git"`/traversal/binary), tag breakouts, 3MB/13MB OOM floods, malicious RESP2 frames (`$99M`/`*99K`/depth-25/70KB line), fake PNG + 81MP decompression bomb, `bounty_id` traversal | **7/7** attack classes blocked fail-closed in **`1.82 s`** (`0` escapes, `0` OOM) | PASS |
| **`SEC-REDIS`** | `NOAUTH` / `WRONGPASS` + `read_only` rootfs + `11/11` disabled admin cmds (`CONFIG`/`FLUSHALL`/`MODULE`/`SHUTDOWN`) | 100% blocked | PASS |
| **`CHAOS-BREAKER`** | 100 consecutive calls during Redis outage + Lua vs Python $e^{-\lambda t}$ parity | **`0.082 ms`** total (**`0.8 µs/call`**), $\Delta_{\max} = 0.000000$ | PASS |
| **`STRESS-REDIS`** | 16 threads $\times$ 25 cycles (`800+` ops + 10KB UTF-8) + `pipeline(30)` benchmark | `0` errors, `p50 = 0.77–1.39 ms`, **`7.9–9.6x`** pipeline speedup | PASS |
| **`AFFECT-PID`** | `4x` unchanged history anti-windup -> `3` tool errors (`ANGER_PIVOT`) -> clean recovery | `0.0000` windup, `25 -> 10 -> 25` iterations | PASS |
| **`WORKER-EGRESS`** | Live `uid=1000` socket probes against Host-GW, LAN, Tailscale & Loopback `:18798` + public HTTPS test | All internal targets **DROPPED**, `CapEff = 0`, public HTTPS `200 OK` | PASS |
| **`WORKER-CHAOS`** | Symlink escapes (`O_NOFOLLOW`), 300MB disk bomb (`RLIMIT_FSIZE`), hung process group (`killpg`) | Symlinks `HTTP 400`, disk bomb killed at `256 MB` (`exit=153`), `0` zombies | PASS |
| **`WORKER-STRESS`** | 4 concurrent parallel builds (`Rust 1.100` + `Clang++ 22` + `Go 1.26` + `Pytest 3.14` + `Node 22`) | All 4 passed in **`450 ms`** wall-time; graceful `SIGTERM` restart **`1.14 s`** | PASS |

---

## Quick Start (Clean Clone)

```bash
git clone https://github.com/m4rba4s/BastionLab.git
cd BastionLab

# 1. Configure primary credentials
cp .env.example .env && chmod 600 .env
# Edit .env and set GEMINI_API_KEY, TELEGRAM_BOT_TOKEN, TELEGRAM_USER_ID, TELEGRAM_USERNAME

# 2. Auto-generate 256-bit internal IPC tokens (0600), copy bundled skills,
#    build all containers (overlaying core_extensions/), and wire IPC bridges
./scripts/bootstrap.sh

# 3. Run the adversarial Sidecar-to-Core trust-boundary test suite (0 LLM tokens)
python3 tests/trust_boundary_suite.py

# 4. Run the generic credential release audit before pushing any changes
python3 scripts/audit_release.py
```

---

## Attribution & License

Released under the [MIT License](LICENSE). Built to extend [`nanobot`](https://github.com/HKUDS/nanobot) with multi-container sandboxing, Redis/NetworkX cognitive primitives, and security research tooling.
