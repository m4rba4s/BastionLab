# BastionLab Core Extensions

Drop-in Python modules overlaid onto [`nanobot`](https://github.com/HKUDS/nanobot) inside `Dockerfile` (`18` modules):

### Cognitive, Affective & Anti-Amnesia Layer
- **`synapse_redis.py`**: Zero-dependency pure-Python RESP2 client (`TCP_NODELAY`, exact byte framing, strict malicious-server frame bounds `64 KB` / `4 MB` / `4096` / depth `16`, `9.6x` pipelining, `0.8 µs` dead-server circuit-breaker, atomic `LUA_AFFECT_UPDATE`).
- **`affect.py`**: Closed-loop Cyber-Affective PID (`boredom`, `excitement`, `anger`, `happiness` in `[0, 1]`), 3-tier adaptive model router, `Hydrogen-High` Code-Bounty lock (`CODE_BOUNTY_HYDROGEN_KEYWORDS`), and Adaptive Slovak & EU Legal Counsel mode (`LEGAL_COUNSEL_KEYWORDS` + `build_legal_counsel_directive`).
- **`working_memory.py`**: Atomic cross-model directive pinning and turn-handoff persistence (`working_memory.json`, `0600`).
- **`context.py`**: Deterministic `< 1 ms`, zero-token **Live Operational Ground Truth** injector (PR ledger, real-time GitHub/CI inbox, active worker sandboxes, radar leads) + conditional zero-overhead Legal Counsel directive injection on legal turns.
- **`agent_memory.py` & `session_manager.py`**: Sliding-tail idle compaction preserving verbatim recent turns and cross-model thought-signature hygiene.

### Execution, Resilience & Autonomous Loops
- **`agent_loop.py`**: Fail-closed zero-token cron script fast-path, 5-minute proactive Fix-First GitHub PR/CI/assignment wakeup (`_prepare_pr_triage_wakeup` locked to `hydrogen_high`), Free-Tier TPM auto-compaction, and multi-slice autonomous bounty continuation (up to 4 slices without manual `"continue"`).
- **`agent_runner.py` & `agent_progress_hook.py`**: Tier-aware per-turn token & EUR budget circuit breaker (`evaluate_turn_cost_guard`) with live `[XX%]` progress telemetry.
- **`agent_tools_self.py`**: Guarded self-inspection and capability introspection tools.
- **`command_builtin.py`**: Zero-token Telegram slash command suite (`/bounty`, `/gh`, `/purple`, `/legal`, `/law`, `/worker`, `/browse`, `/evolve`, `/key`, `/approve`).

### Billing, Quota Self-Healing & Providers
- **`key_tier.py` & `quota_doctor.py`**: Hot-swappable `Free Tier <-> Paid Tier` vault (`mtime`-cached), automatic `HTTP 402/403` failover (`402 Auto-Shield`), 6-class quota diagnostics, and exception secret redaction.
- **`providers_base.py`, `fallback_provider.py` & `openai_compat_provider.py`**: `0 ms` Free-Tier `limit: 0` bypass, sliding 62s TPM pacer, `Hydrogen-sticky pacer` (`22s -> 40s` self-paced retry on transient `429`/`503`), and exact `last_used_model` telemetry.

### Single-Owner Telegram Fortress
- **`telegram_manifest.py` & `telegram_runtime.py`**: 2-factor `numeric_id|username` (AND) binding, pre-queue anti-bot/anti-channel wall, private-only lockdown with immediate `my_chat_member` auto-leave, silent drop, outbound `chat_id` guard, `<untrusted_forwarded_telegram_message>` prompt barrier, and persistent interactive inline keyboards (`inline_keyboards=True`).
