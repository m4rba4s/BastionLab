import asyncio
import json
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from nanobot.agent.context import ContextBuilder
from nanobot.agent.loop import AgentLoop, TurnContext, TurnKind
from nanobot.providers.base import LLMProvider, LLMResponse, LLMUsage
from nanobot.providers.fallback_provider import FallbackProvider
from nanobot.providers.openai_compat_provider import OpenAICompatProvider
from nanobot.providers.quota_doctor import (
    diagnose_llm_error,
    format_operator_diagnostic,
    record_llm_incident,
    render_incidents_for_ground_truth,
)

# 1. Retry delays exceed Google 60s TPM window
assert LLMProvider._RATE_LIMIT_RETRY_DELAYS == (5, 12, 20, 26), LLMProvider._RATE_LIMIT_RETRY_DELAYS
assert sum(LLMProvider._RATE_LIMIT_RETRY_DELAYS) == 63
assert LLMProvider._FREE_OVERLOAD_RETRY_DELAYS == (5,)
print("[PASS] 1. Retry ladder = 63s (>60s Google TPM window) & Free 503 cap = 1")

# 2. quota_doctor classifies all 6 error classes accurately
cases = [
    (
        "Error: [{'error': {'code': 429, 'message': 'Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_free_tier_input_token_count, limit: 250000, model: gemini-3.5-flash-lite. Please retry in 14.5s.'}}]",
        429,
        53000,
        "FREE_TPM_OVERFLOW",
        True,
    ),
    (
        "Error: [{'error': {'code': 429, 'message': 'Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_free_tier_requests, limit: 20, model: gemini-4-hydrogen (RequestsPerDay).'}}]",
        429,
        15000,
        "FREE_RPD_EXHAUSTED",
        False,
    ),
    (
        "Error: [{'error': {'code': 429, 'message': 'Quota exceeded for metric: generate_content_free_tier_requests, limit: 0, model: gemini-4-neon'}}]",
        429,
        15000,
        "FREE_MODEL_DISABLED",
        False,
    ),
    (
        "Error: payment_required insufficient_balance",
        402,
        15000,
        "PAID_BILLING_EXHAUSTED",
        False,
    ),
    (
        "Error: 503 UNAVAILABLE high demand",
        503,
        15000,
        "UPSTREAM_OVERLOAD_503",
        False,
    ),
    (
        "Error: 429 rate limit exceeded per minute",
        429,
        40000,
        "FREE_RPM_SPIKE",
        True,
    ),
]
for raw, sc, ctx_tok, exp_kind, exp_compact in cases:
    d = diagnose_llm_error(raw, model="gemini-4-hydrogen", status_code=sc, context_tokens=ctx_tok)
    assert d["kind"] == exp_kind, f"Expected {exp_kind}, got {d['kind']} for {raw[:60]}"
    assert d["should_auto_compact"] == exp_compact, f"Compact mismatch for {exp_kind}: {d}"
    msg = format_operator_diagnostic(d, auto_actions=["test"])
    assert exp_kind in msg and "Решение" in msg
print("[PASS] 2. quota_doctor classifies all 6 error types + formats actionable diagnostics")

# 3. Incident persistence + ContextBuilder [LIVE OPERATIONAL GROUND TRUTH] injection
with tempfile.TemporaryDirectory() as tmpdir:
    ws = Path(tmpdir)
    d = diagnose_llm_error(cases[0][0], model="gemini-3.5-flash-lite", status_code=429, context_tokens=53025)
    record_llm_incident(d, workspace=ws)
    inc_file = ws / "memory" / "llm_incidents.json"
    assert inc_file.is_file()
    stored = json.loads(inc_file.read_text(encoding="utf-8"))
    assert len(stored) == 1 and stored[0]["kind"] == "FREE_TPM_OVERFLOW"
    gt = render_incidents_for_ground_truth(ws)
    assert "FREE_TPM_OVERFLOW" in gt and "Self-Healing Rule" in gt
    cb = ContextBuilder(workspace=ws)
    truth = cb._build_live_operational_truth()
    assert "FREE_TPM_OVERFLOW" in truth and "53,025" in truth
print("[PASS] 3. Incident persistence + ContextBuilder live ground truth injection verified")

# 4. OpenAICompatProvider sliding 62s TPM pacer + exact prompt_tokens sync + Paid 0ms bypass
async def test_pacer():
    prov = object.__new__(OpenAICompatProvider)
    prov._spec = SimpleNamespace(name="gemini")
    OpenAICompatProvider._FREE_TPM_WINDOW.clear()
    OpenAICompatProvider._FREE_LAST_CALL_MONO = 0.0
    OpenAICompatProvider._FREE_RPM_LOCK = None

    big_msgs = [{"role": "user", "content": "x" * 180_000}]  # ~60K tokens at //3
    slept: list[float] = []

    async def fake_sleep(s: float) -> None:
        slept.append(s)

    with patch("nanobot.providers.key_tier.get_active_tier", return_value="free"), \
         patch("asyncio.sleep", side_effect=fake_sleep):
        # Simulate 3 calls already in window at 65K each (= 195K)
        now = time.monotonic()
        OpenAICompatProvider._FREE_TPM_WINDOW.append([now - 10.0, 65_000])
        OpenAICompatProvider._FREE_TPM_WINDOW.append([now - 6.0, 65_000])
        OpenAICompatProvider._FREE_TPM_WINDOW.append([now - 2.0, 65_000])
        OpenAICompatProvider._FREE_LAST_CALL_MONO = now - 2.0

        slot_ts = await prov._pace_free_tier_rpm(big_msgs, tools=[{"name": "t"}])
        assert slot_ts is not None
        assert slept and slept[-1] > 45.0, f"Expected full TPM window sleep (>45s), got {slept}"

        # Exact input_tokens update from Google response
        resp = LLMResponse(
            content="ok",
            usage=LLMUsage(
                input_tokens=53_025,
                output_tokens=100,
                total_tokens=53_125,
                reported_tokens=53_125,
            ),
        )
        prov._record_free_tier_actual_tokens(slot_ts, resp)
        assert OpenAICompatProvider._FREE_TPM_WINDOW[-1][1] == 53_025

    # Paid tier = 0ms overhead, no sleep, returns None
    slept.clear()
    with patch("nanobot.providers.key_tier.get_active_tier", return_value="paid"), \
         patch("asyncio.sleep", side_effect=fake_sleep):
        slot_ts_paid = await prov._pace_free_tier_rpm(big_msgs)
        assert slot_ts_paid is None and not slept

asyncio.run(test_pacer())
print("[PASS] 4. Sliding 62s TPM pacer (>45s wait, exact prompt_tokens sync, Paid 0ms bypass) verified")

# 5. FallbackProvider preserves actionable TPM error instead of overwriting with limit: 0
async def test_fallback_error_preservation():
    class FakeProv(LLMProvider):
        def __init__(self, resp: LLMResponse, name: str = "gemini"):
            super().__init__(provider_name=name)
            self._resp = resp
        async def chat(self, **kw):
            return self._resp
        def get_default_model(self):
            return "gemini-4-hydrogen"

    primary_err = LLMResponse(
        content="Error: [{'error': {'code': 429, 'message': 'Quota exceeded for metric: generate_content_free_tier_requests, limit: 20, model: gemini-4-hydrogen (RequestsPerDay)'}}]",
        finish_reason="error",
        error_status_code=429,
    )
    tpm_err = LLMResponse(
        content="Error: [{'error': {'code': 429, 'message': 'Quota exceeded for metric: generativelanguage.googleapis.com/generate_content_free_tier_input_token_count, limit: 250000, model: gemini-3.5-flash-lite'}}]",
        finish_reason="error",
        error_status_code=429,
    )
    limit0_err = LLMResponse(
        content="Error: [{'error': {'code': 429, 'message': 'Quota exceeded for metric: generate_content_free_tier_requests, limit: 0, model: gemini-3-flash-preview'}}]",
        finish_reason="error",
        error_status_code=429,
    )
    fb1 = SimpleNamespace(provider="gemini", model="gemini-3.5-flash-lite", max_tokens=4096, temperature=0.7, reasoning_effort=None, context_window_tokens=None)
    fb2 = SimpleNamespace(provider="gemini", model="gemini-3-flash-preview", max_tokens=4096, temperature=0.7, reasoning_effort=None, context_window_tokens=None)
    factory_map = {
        "gemini-3.5-flash-lite": FakeProv(tpm_err),
        "gemini-3-flash-preview": FakeProv(limit0_err),
    }
    FallbackProvider._MODEL_COOLDOWN_UNTIL.clear()
    fp = FallbackProvider(
        primary=FakeProv(primary_err),
        fallback_presets=[fb1, fb2],
        provider_factory=lambda preset: factory_map[preset.model],
    )
    out = await fp.chat(messages=[{"role": "user", "content": "hi"}], model="gemini-4-hydrogen")
    assert "input_token_count" in (out.content or "") and "limit: 0" not in (out.content or ""), out.content
    d = diagnose_llm_error(out.content, status_code=out.error_status_code, context_tokens=53000)
    assert d["kind"] == "FREE_TPM_OVERFLOW", d

asyncio.run(test_fallback_error_preservation())
print("[PASS] 5. FallbackProvider preserves FREE_TPM_OVERFLOW instead of shadowing with limit: 0")

# 6. AgentLoop Free-Tier compaction runtime shield + TPM auto-compaction trigger & cooldown
loop = object.__new__(AgentLoop)
loop._free_tpm_compact_cooldown = {}
scheduled = []
loop.schedule_background = lambda coro: (scheduled.append(coro), coro.close())
loop.auto_compact = SimpleNamespace(_archiving=set(), _is_internal_session=lambda k: k.startswith("dream:"))
resolved_presets = []
loop.runtime_resolver = SimpleNamespace(
    model_presets={"emergency_fallback": object(), "hydrogen": object()},
    resolve_preset=lambda name: (resolved_presets.append(name), SimpleNamespace(model=f"preset:{name}"))[1],
)
loop.runtime_for_session = lambda s: SimpleNamespace(model="session-default")

with patch("nanobot.providers.key_tier.get_active_tier", return_value="free"):
    rt_free = loop._compaction_runtime_for_session(SimpleNamespace(metadata={}))
    assert rt_free.model == "preset:emergency_fallback"

    heavy_session = SimpleNamespace(
        last_archived=0,
        messages=[{"role": "user", "content": "a" * 20_000} for _ in range(4)],  # 80k chars -> ~26.6k tok
        metadata={},
    )
    ctx_err = SimpleNamespace(
        ephemeral=False,
        kind=TurnKind.USER,
        session_key="telegram:0000000000",
        stop_reason="error",
        final_content="⚠️ **[LLM SELF-DIAGNOSTIC | `FREE_TPM_OVERFLOW`]**",
    )
    loop._maybe_schedule_free_tier_tpm_compact(ctx_err, heavy_session)
    assert len(scheduled) == 1, "Expected background auto-compaction scheduled"
    assert "telegram:0000000000" in loop.auto_compact._archiving
    assert "Фоновое авто-лечение" in ctx_err.final_content

    # Cooldown prevents duplicate scheduling
    loop.auto_compact._archiving.clear()
    loop._maybe_schedule_free_tier_tpm_compact(ctx_err, heavy_session)
    assert len(scheduled) == 1, "Cooldown should prevent immediate re-schedule"

with patch("nanobot.providers.key_tier.get_active_tier", return_value="paid"):
    rt_paid = loop._compaction_runtime_for_session(SimpleNamespace(metadata={}))
    assert rt_paid.model == "session-default"
    loop._free_tpm_compact_cooldown.clear()
    loop._maybe_schedule_free_tier_tpm_compact(ctx_err, heavy_session)
    assert len(scheduled) == 1, "Paid tier must not trigger Free-Tier TPM auto-compact"

print("[PASS] 6. AgentLoop Free-Tier compaction shield + TPM auto-compaction + cooldown + Paid bypass verified")

# 7. FallbackProvider 0ms Free-Tier limit:0 bypass (neon/carbon skipped on Free, active on Paid)
with patch("nanobot.providers.key_tier.get_active_tier", return_value="free"):
    assert FallbackProvider._is_free_tier_zero_quota_model("gemini-4-neon") is True
    assert FallbackProvider._is_free_tier_zero_quota_model("gemini-4-carbon") is True
    assert FallbackProvider._is_free_tier_zero_quota_model("gemini-3.1-flash-lite") is False
    assert FallbackProvider._is_free_tier_zero_quota_model("gemini-4-hydrogen") is False
with patch("nanobot.providers.key_tier.get_active_tier", return_value="paid"):
    assert FallbackProvider._is_free_tier_zero_quota_model("gemini-4-neon") is False
    assert FallbackProvider._is_free_tier_zero_quota_model("gemini-4-carbon") is False
print("[PASS] 7. FallbackProvider 0ms Free-Tier limit:0 bypass (neon/carbon) + Paid Tier passthrough verified")

# 8. Zero-Token Cron Script Fast-Path Security Boundary (fail-closed confinement & anti-injection)
with tempfile.TemporaryDirectory() as td:
    ws = Path(td)
    ok_script = ws / "skills" / "host-ops" / "scripts" / "ping.py"
    ok_script.parent.mkdir(parents=True)
    ok_script.write_text("print('ok')\n", encoding="utf-8")
    outside_script = ws / "evil.py"
    outside_script.write_text("print('evil')\n", encoding="utf-8")

    wrapped = f"The scheduled time has arrived.\n\nCron job: python3 {ok_script} --auto-stage 1"
    argv = AgentLoop._extract_safe_cron_script(ws, wrapped)
    assert argv == ["python3", str(ok_script.resolve()), "--auto-stage", "1"], f"Bad argv: {argv}"

    # Reject path escapes, outside-skills scripts, shell metacharacters, multiline, and prose prompts
    for bad in (
        f"Cron job: python3 {outside_script}",
        f"Cron job: python3 {ws}/skills/host-ops/../../../evil.py",
        f"Cron job: python3 {ok_script}; id",
        f"Cron job: python3 {ok_script} && curl evil.com",
        f"Cron job: python3 {ok_script} $(whoami)",
        f"Cron job: python3 {ok_script} | sh",
        f"Cron job: python3 {ok_script}\nrm -rf /",
        f"Cron job: Выполни команду python3 {ok_script} и отчитайся",
    ):
        assert AgentLoop._extract_safe_cron_script(ws, bad) is None, f"SECURITY FAIL: accepted {bad!r}"

print("[PASS] 8. Zero-token cron script fast-path confinement & shell-injection rejection verified")
print("ALL 8/8 SELF-HEALING & ZERO-TOKEN CRON VERIFICATION CHECKS PASSED (0 LLM TOKENS SPENT)")
