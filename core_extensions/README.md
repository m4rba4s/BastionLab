# BastionLab Core Extensions

Drop-in Python modules overlaid onto [`nanobot`](https://github.com/HKUDS/nanobot) inside `Dockerfile`:

- **`synapse_redis.py`**: Zero-dependency pure-Python RESP2 client featuring `TCP_NODELAY`, exact byte framing (`_read_exact`), strict malicious-server frame bounds (`64 KB` line / `4 MB` bulk / `4096` array / depth `16`), single-roundtrip `pipeline()` batching (**9.6x speedup**), a **0.8 µs** dead-server circuit-breaker for zero-stall fallback, and atomic `LUA_AFFECT_UPDATE` exponential decay.
- **`affect.py`**: Closed-Loop Cyber-Affective PID controller (`boredom`, `excitement`, `anger`, `happiness` in `[0, 1]`) with discrete turn-delta signature deduplication (eliminating sliding-window integral windup), hardware `max_iterations` throttling (`25 -> 10` on `ANGER_PIVOT`), behavioral ZSET tool reinforcement, and a 3-tier adaptive model router.
- **`key_tier.py`**: Hot-swappable `Free Tier <-> Paid Tier` API key vault (`mtime`-cached), automatic `HTTP 402/403` failover (`402 Auto-Shield`), and regex API secret redaction (`redact_api_secrets`).
- **`telegram_runtime.py` & `telegram_manifest.py`**: Single-owner Telegram fortress enforcing 2-factor `numeric_id|username` (AND) binding, pre-queue anti-bot/anti-channel filtering, private-only lockdown with immediate `my_chat_member` auto-leave, silent drop without pairing replies, outbound `chat_id` delivery guard, and `<untrusted_forwarded_telegram_message>` prompt-injection isolation.
