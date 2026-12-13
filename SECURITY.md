# BastionLab Security & Trust Boundary Model

BastionLab is designed around **defense-in-depth containment** under the assumption that external webpages, GitHub issues, third-party repository build scripts (`build.rs`, `setup.py`, `package.json`), legal websites, and prompt observations are potentially adversarial.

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
   - Explicit Two-Phase Human Approval is required before external ATS submissions (`/browse approve <id>`), GitHub PR pushes (`/bounty approve <id>`), or public GitHub issue claims (`/gh send-claim <id>`).

5. **Credential Hygiene**
   - `core_extensions/key_tier.py` redacts API tokens from provider exceptions before logging or chat delivery.
   - `skills/night-bounty/scripts/bounty_ctl.py` passes GitHub auth via `GIT_CONFIG_*` environment variables (avoiding `/proc/cmdline` and traceback leakage).
   - `scripts/audit_release.py` provides a fail-closed pre-push credential scanner.

6. **Sidecar-to-Core RPC Trust-Boundary Hardening (`V1`–`V6`)**
   Assuming any sidecar (`bounty-builder-sandbox`, `aegis-browser`, or `synapse-redis`) is compromised and actively attempts to pivot into Core (`nanobot`):
   - **V1 (`git apply` / Symlink / Git-Hook Injection)**: `skills/night-bounty/scripts/bounty_ctl.py` validates every sidecar-returned unified diff (`_validate_safe_unified_diff`: 512 KB cap, rejecting NUL bytes, binary patches, symlink/gitlink modes `120*`/`160*`, Git C-quoted octal path escapes `"b/\056git/..."`, `..`, absolute paths, and `.git`/`.gitmodules` targets) and executes `git -c core.symlinks=false -c core.hooksPath=/dev/null apply --check -` before applying.
   - **V2 (Prompt-Injection Tag Breakout)**: Both `worker_ctl.py` and `browser_ctl.py` wrap untrusted sidecar outputs in `<untrusted_*>` delimiters and escape case-insensitive closing-tag breakout attempts (`</untrusted_*`) plus control/angle characters in URLs.
   - **V3 (Sidecar OOM Response Flood)**: All sidecar HTTP clients enforce bounded streaming reads (`2 MB` JSON cap in `worker_ctl.py` and `browser_ctl.py`; `12 MB` binary screenshot cap; `512 KB + 64 KB` cap in `bounty_ctl.py`), aborting with `HTTP 502` instead of exhausting Core's `2 GiB` memory limit.
   - **V4 (Malicious RESP2 Framing)**: `core_extensions/synapse_redis.py` caps RESP2 header lines (`64 KB`), bulk strings (`4 MB`), array lengths (`4096`), and nesting depth (`16`), immediately closing the socket and raising `SynapseRedisError` on frame abuse.
   - **V5 (Malicious Browser Artifacts & PNG Decompression Bombs)**: `browser_ctl.py` validates `app_id`, `https?://` stage URLs, `screenshot_name` (no `..`/traversal), and strict `\x89PNG\r\n\x1a\n` magic bytes. `send_tg_file.py` enforces `PIL.Image.MAX_IMAGE_PIXELS = 40_000_000` and fails closed on decompression bombs without uploading them.
   - **V6 (`bounty_id` Path Traversal)**: `bounty_ctl.py` enforces `^[A-Za-z0-9._-]{1,96}$` (no `..`) plus resolved `STAGED_DIR` containment checks in `cmd_package`, `cmd_approve`, and `cmd_cancel`.

7. **Single-Owner Telegram Ingress & Egress Lockdown (`core_extensions/telegram_runtime.py`)**
   - **2-Factor `numeric_id|username` (AND) Binding**: Entries in `allowFrom` using `id|username` require BOTH the immutable Telegram numeric `user_id` AND case-insensitive `@username` to match; bare username takeover cannot impersonate the owner.
   - **Pre-Queue Anti-Bot / Anti-Channel Wall**: Rejects `user.is_bot`, inline `via_bot`, anonymous `sender_chat`, and `is_automatic_forward` updates *before* allocating per-chat reorder queues or worker tasks.
   - **Private-Only Mode & Auto-Leave Groups (`groupPolicy: "disabled"`)**: Silently drops non-private chats and invokes `leave_chat()` immediately on group messages or `my_chat_member` invitations.
   - **Silent-Drop & Disabled Pairing (`allowPairing: false`)**: Unauthorized senders receive zero replies, zero pairing codes, and `pairing.json` approvals are ignored.
   - **Outbound `chat_id` Guard**: `send()` and `send_delta()` refuse delivery to any `chat_id` outside the authorized owner IDs even if an internal tool attempts redirection.
   - **External Forward Prompt Barrier**: Messages forwarded from external bots, users, or channels are isolated inside `<untrusted_forwarded_telegram_message>` with closing-tag breakout escaping.

8. **Smart GitHub & Adaptive Legal Counsel Trust Boundaries**
   - **Public Comment OpSec & Reputation Gate (`gh_smart_bounty.py`)**: `_validate_public_comment_safety()` fails closed on any outgoing GitHub comment containing API key/token signatures or leaked internal `<untrusted_*>` wrapper tags.
   - **Assignee & Repository Compliance Gates (`bounty_ctl.py`)**: Blocks PR submission to AI-restricted repositories and enforces live `Expensify/App` assignee verification prior to opening PRs.
   - **Untrusted External Law Text Isolation (`sk_law_research.py`)**: All scraped Slovak/EU statutory texts are wrapped inside `<untrusted_legal_source>` with closing-tag escaping, cached strictly with `0600` permissions, and checked by a fail-closed Anti-Slop gate before drafting.

9. **Epistemic Truth Layer, Blind Adversarial Critic & API Policy Verifier (Phases 1–4)**
   - **End-to-End Data Tainting (`dedup_engine.py`, `dream_consolidator.py`, `working_memory.py`, `agent_memory.py`)**: Enforces the strict trust lattice `owner_verified > sandbox_proven > external_untrusted`; Dream consolidation never escalates trust tiers or silently merges contradictory clusters (`hypotheses.status='conflicted'`), and `external_untrusted` items are blocked from mutating flows (`DATA_TAINT_BLOCK`).
   - **Content-Addressed RPC Replay Log (`rpc_replay_and_pid.py`)**: Redacts all credentials/tokens before hashing and persisting `req_sha256`/`resp_sha256` into `0600` SQLite for zero-container deterministic verification.
   - **Blind Adversarial Critic (`blind_critic.py`)**: Locked inside `evolve_manager.FORBIDDEN_TARGETS`; enforces fail-closed blind checks before `/bounty approve`, auto-refutation over `/purple` findings, and Red-Team AST diff auditing inside `/evolve`.
   - **Zero-`eval()` Production Invariant**: All production code across `skills/`, `core_extensions/`, `bounty_worker/`, and `browser_sandbox/` is CI-locked against `eval()`, `exec()`, `os.system()`, `pickle.load(s)`, bare `except:`, and `subprocess(..., shell=True)` (including an AST-only BitVector evaluator in `re_workbench.py`).
   - **Allowlist-Gated Differential API Policy Verifier (`api_policy_diff.py`)**: Strictly fail-closed (`ALLOWLIST_BLOCK`) on unauthorized or internal hosts; scrubs credentials before persisting `0600` regression artifacts.

## Explicit Scope & Residual Trust Boundaries (What This Does NOT Guarantee)

To keep security claims realistic and verifiable, BastionLab explicitly recognizes the following residual trust boundaries:
- **Shared Linux Kernel & Docker Daemon**: Containers share the host Linux kernel (not hardware microVMs like Firecracker/Kata). A Linux kernel 0-day or container-runtime escape remains outside standard Docker isolation.
- **Core (`nanobot`) Compromise**: If an attacker gains arbitrary code execution directly inside the `nanobot` core container (e.g., via unmitigated prompt injection into an unrestricted tool), they hold the sidecar IPC tokens in `data/workspace/.*_token`. Hardening tool policies and human approval gates remains mandatory.
- **Supply Chain**: Upstream container base images (`python:3.12-slim`, `fedora:44`, `redis:7.4-alpine`) and `pip`/`dnf` packages are trusted unless pinned by digest in downstream deployments.
- **Prompt Injection Completeness**: Delimiter wrapping (`<untrusted_*>`) with tag-breakout escaping raises the bar against indirect prompt injection, but deterministic tool gating (Two-Phase Approval + isolated sidecars) remains the primary enforcement boundary.
