# BastionLab Security & Trust Boundary Model

BastionLab is designed around **defense-in-depth containment** under the assumption that external webpages, GitHub issues, third-party repository build scripts (`build.rs`, `setup.py`, `package.json`), and prompt observations are potentially adversarial.

## Enforced Containment Boundaries

1. **Segregated Storage (`SELinux :Z` Isolation)**
   - The agent core (`nanobot`) never shares its `./data` volume with untrusted execution sidecars.
   - `aegis-browser` (`./browser_state:/state:Z`), `synapse-redis` (`./synapse_state:/data:Z`), and `bounty-builder-sandbox` (`./worker_state:/work:Z`) each use isolated private MCS volumes.
   - Cross-container interaction occurs strictly through authenticated internal HTTP/RESP2 RPC bridges (`X-Browser-Token`, `X-Worker-Token`, `SYNAPSE_REDIS_PASS`).

2. **Container-NetNS `nftables` Egress Lockdown (`bounty-builder-sandbox`)**
   - Untrusted builds and test suites execute as UID `1000` (`builder`, `CapEff = 0000000000000000`, `read_only: true` rootfs, `RLIMIT_FSIZE = 256 MB`, `RLIMIT_CORE = 0`, process-group `killpg` timeout reaping).
   - PID 1 (`workerd.py`) loads an isolated container-netns `nftables` ruleset (`inet worker_guard`) dropping outbound packets from `uid 1000` to `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, IPv6 ULA/link-local, and `127.0.0.0/8:18798`, while preserving public package registries and local unit-test loopback sockets.
   - File RPC endpoints (`/v1/read_file`, `/v1/write_file`) enforce intermediate symlink rejection + `O_NOFOLLOW` + `stat.S_ISREG` checks against TOCTOU symlink escapes.

3. **Hardened Cognitive Bus (`synapse-redis`)**
   - Internal-only Docker network (`botz-synapse-ipc`, `internal: true`), zero exposed host ports, `read_only: true` rootfs, `noexec,nosuid` `/tmp`, `cap_drop: [ALL]`, 256-bit `requirepass`.
   - 11 administrative Redis commands (`CONFIG`, `FLUSHALL`, `FLUSHDB`, `SHUTDOWN`, `DEBUG`, `MODULE`, `SLAVEOF`, `REPLICAOF`, `BGSAVE`, `BGREWRITEAOF`, `SAVE`) are disabled via `--rename-command`.

4. **Browser Isolation & Two-Phase Action Locks (`aegis-browser`)**
   - Post-connect `response.server_addr()` DNS-rebinding verification, WebRTC UDP leak mitigation, `service_workers="block"`, and `<untrusted_browser_observation>` wrapping.
   - Explicit Two-Phase Human Approval is required before external ATS submissions (`/browse approve <id>`) or GitHub PR pushes (`/bounty approve <id>`).

5. **Credential Hygiene**
   - `core_extensions/key_tier.py` redacts API tokens from provider exceptions before logging or chat delivery.
   - `skills/night-bounty/scripts/bounty_ctl.py` passes GitHub auth via `GIT_CONFIG_*` environment variables (avoiding `/proc/cmdline` and traceback leakage).
   - `scripts/audit_release.py` provides a fail-closed pre-push credential scanner.

## Explicit Scope & Residual Trust Boundaries (What This Does NOT Guarantee)

To keep security claims realistic and verifiable, BastionLab explicitly recognizes the following residual trust boundaries:
- **Shared Linux Kernel & Docker Daemon**: Containers share the host Linux kernel (not hardware microVMs like Firecracker/Kata). A Linux kernel 0-day or container-runtime escape remains outside standard Docker isolation.
- **Core (`nanobot`) Compromise**: If an attacker gains arbitrary code execution directly inside the `nanobot` core container (e.g., via unmitigated prompt injection into an unrestricted tool), they hold the sidecar IPC tokens in `data/workspace/.*_token`. Hardening tool policies and human approval gates remains mandatory.
- **Supply Chain**: Upstream container base images (`python:3.12-slim`, `fedora:44`, `redis:7.4-alpine`) and `pip`/`dnf` packages are trusted unless pinned by digest in downstream deployments.
- **RPC Abuse & Side-Channel Bounds**: Independent adversarial review of RPC parsers, resource exhaustion paths, and cross-boundary data flows is actively welcomed.
