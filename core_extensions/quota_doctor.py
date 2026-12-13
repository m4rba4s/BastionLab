"""
Self-Healing LLM Quota Diagnostics & Incident Telemetry (`quota_doctor.py`).

Classifies provider errors (Free-Tier 250K TPM overflow, RPM spike, 20 RPD exhaustion,
limit:0 disabled model, Paid 402 billing, 503 overload), persists structured incidents
to `<workspace>/memory/llm_incidents.json` so the agent sees its own failures in
[LIVE OPERATIONAL GROUND TRUTH], and renders actionable diagnostics for the operator.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

_DEFAULT_WORKSPACE = Path(os.environ.get("NANOBOT_WORKSPACE", "/home/nanobot/.nanobot/workspace"))
_RETRY_DELAY_RX = re.compile(r'"retryDelay"\s*:\s*"([^"]+)"|retry in\s+([0-9hms.]+)', re.IGNORECASE)
_LIMIT_RX = re.compile(r"\blimit:\s*(\d+)", re.IGNORECASE)
_MODEL_RX = re.compile(r"\bmodel:\s*([A-Za-z0-9._-]+)", re.IGNORECASE)
_MAX_INCIDENTS = 10


def _active_tier_safe() -> str:
    try:
        from nanobot.providers.key_tier import get_active_tier

        return get_active_tier()
    except Exception:
        return "unknown"


def diagnose_llm_error(
    raw_content: str | None,
    *,
    model: str = "",
    status_code: int | None = None,
    context_tokens: int = 0,
) -> dict[str, Any]:
    """Produce a structured root-cause diagnosis for an LLM provider error."""
    raw = str(raw_content or "")
    low = raw.lower()
    tier = _active_tier_safe()

    m_mod = _MODEL_RX.search(raw)
    detected_model = (m_mod.group(1) if m_mod else model) or "unknown"
    m_lim = _LIMIT_RX.search(raw)
    detected_limit = int(m_lim.group(1)) if m_lim else None
    m_ret = _RETRY_DELAY_RX.search(raw)
    retry_hint = (m_ret.group(1) or m_ret.group(2)) if m_ret else ""

    kind = "UNKNOWN_LLM_ERROR"
    summary = "Неизвестная ошибка LLM-провайдера."
    recommended_action = "Проверь `/pulse` и логи; при необходимости выполни `/compact` или `/key paid`."
    should_auto_compact = False

    if status_code == 402 or "payment_required" in low or "insufficient_balance" in low or "billing_hard_limit" in low:
        kind = "PAID_BILLING_EXHAUSTED"
        summary = f"Платёжный лимит/баланс ключа (`tier={tier}`, `model={detected_model}`) исчерпан (HTTP 402)."
        recommended_action = "Пополни баланс или переключись на `/key free` (402 Auto-Shield должен переключить автоматически)."
    elif "503" in low or status_code == 503 or "high demand" in low or "unavailable" in low:
        kind = "UPSTREAM_OVERLOAD_503"
        summary = f"Временная перегрузка серверов Google на `{detected_model}` (HTTP 503 high demand)."
        recommended_action = "Повторить запрос через 10–30 сек; на Free Tier ретраи 503 ограничены 1 попыткой для экономии 20 RPD."
    elif "429" in low or status_code == 429 or "quota" in low or "resource_exhausted" in low:
        if detected_limit == 0 or "limit: 0" in low:
            kind = "FREE_MODEL_DISABLED"
            summary = f"Модель `{detected_model}` имеет `limit: 0` на Free Tier (отключена Google для бесплатного ключа)."
            recommended_action = "На Free Tier используй `/model auto` (Hydrogen/Flash-Lite), либо включи `/key paid` для Neon/Carbon."
        elif (
            "input_token_count" in low
            or "inputtokens" in low
            or detected_limit == 250000
        ) and (
            "perminute" in low
            or "per minute" in low
            or "input_token_count" in low
            or detected_limit == 250000
        ):
            kind = "FREE_TPM_OVERFLOW"
            should_auto_compact = context_tokens >= 22_000
            summary = (
                f"Пробит лимит **250K input-токенов/мин (TPM)** на `{detected_model}` (`tier={tier}`, "
                f"размер контекста ~`{context_tokens:,}` токенов/ход — за минуту влезает ~{max(1, 240_000 // max(1, context_tokens))} вызов(а))."
            )
            recommended_action = (
                "Выполни `/compact` (сожмёт контекст в 3× раза и ускорит Free Tier), "
                "или переключись на `/key paid` (убирает Free 250K TPM)."
            )
        elif "perday" in low or "per day" in low or "requests per day" in low or detected_limit == 20:
            kind = "FREE_RPD_EXHAUSTED"
            lim_txt = f" ({detected_limit}/day)" if detected_limit else ""
            ret_txt = f", сброс через `{retry_hint}`" if retry_hint else ""
            summary = f"Исчерпан суточный лимит Free Tier{lim_txt} для `{detected_model}`{ret_txt}."
            recommended_action = "Дождись сброса в 08:00 UTC (09:00 CET) на `flash-lite`, либо включи `/key paid`."
        elif "perminute" in low or "per minute" in low or "rate limit" in low or "rate_limit" in low:
            kind = "FREE_RPM_SPIKE"
            should_auto_compact = context_tokens >= 36_000
            summary = f"Временный минутный спайк **RPM/TPM** на `{detected_model}` (`tier={tier}`, контекст ~`{context_tokens:,}` tok)."
            recommended_action = "Подожди 15–30 сек (TPM/RPM pacer активен); при большом контексте сделай `/compact` или `/key paid`."
        else:
            kind = "QUOTA_EXHAUSTED_429"
            should_auto_compact = (tier == "free" and context_tokens >= 32_000)
            summary = (
                f"Провайдер вернул HTTP 429 (`tier={tier}`, `model={detected_model}`, "
                f"контекст ~`{context_tokens:,}` tok{f', retry={retry_hint}' if retry_hint else ''})."
            )
            recommended_action = (
                "Если это Free Tier с тяжёлым контекстом (>35K tok) — сделай `/compact` (снимает 250K TPM), "
                "либо переключись на `/key paid`."
            )
    elif "circuit open and no fallbacks available" in low or "all fallback" in low:
        kind = "ALL_MODELS_COOLED_DOWN"
        if tier == "free":
            summary = (
                f"Все модели **Free Tier** (`{detected_model}` и все fallback-и) сейчас в cooldown "
                f"после исчерпания суточного лимита (RPD)."
            )
            recommended_action = (
                "Включи **`/key paid`** (мгновенно сбрасывает cooldown/circuit breaker и поднимает Hydrogen/Neon), "
                "либо дождись сброса Free Tier в 08:00 UTC (09:00 CET). Для смены модели используй `/model` (со слэшем)."
            )
        else:
            summary = f"Circuit breaker открыт для `{detected_model}` (`tier={tier}`), доступных fallback-моделей нет."
            recommended_action = "Подожди 1–5 мин или проверь баланс/ключ через `/key status`."
    elif "timeout" in low or "timed out" in low:
        kind = "UPSTREAM_TIMEOUT"
        summary = f"Таймаут ответа от `{detected_model}`."
        recommended_action = "Повторить запрос; если контекст велик — `/compact`."

    return {
        "ts": time.time(),
        "ts_utc": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "kind": kind,
        "tier": tier,
        "model": detected_model,
        "status_code": status_code,
        "limit": detected_limit,
        "retry_hint": retry_hint,
        "context_tokens": int(context_tokens or 0),
        "should_auto_compact": should_auto_compact,
        "summary": summary,
        "recommended_action": recommended_action,
    }


def record_llm_incident(diagnosis: dict[str, Any], workspace: Path | None = None) -> None:
    """Persist structured LLM error telemetry atomically for agent self-awareness."""
    ws = workspace or _DEFAULT_WORKSPACE
    path = ws / "memory" / "llm_incidents.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        if path.is_file():
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                items = [x for x in loaded if isinstance(x, dict)]
        # Deduplicate rapid identical incidents within 10s
        if items:
            last = items[-1]
            if (
                last.get("kind") == diagnosis.get("kind")
                and last.get("model") == diagnosis.get("model")
                and (float(diagnosis.get("ts", 0)) - float(last.get("ts", 0))) < 10.0
            ):
                items[-1] = diagnosis
            else:
                items.append(diagnosis)
        else:
            items.append(diagnosis)
        items = items[-_MAX_INCIDENTS:]
        fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".inc_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(items, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    except Exception:
        pass


def format_operator_diagnostic(
    diagnosis: dict[str, Any],
    *,
    auto_actions: list[str] | None = None,
) -> str:
    """Render a transparent, actionable self-diagnostic message for Telegram/CLI."""
    lines = [
        f"⚠️ **[LLM SELF-DIAGNOSTIC | `{diagnosis.get('kind', 'ERROR')}`]**",
        f"• **Причина**: {diagnosis.get('summary')}",
        f"• **Состояние**: `tier={diagnosis.get('tier')}` | `model={diagnosis.get('model')}` | `ctx≈{int(diagnosis.get('context_tokens') or 0):,} tok`",
    ]
    if auto_actions:
        lines.append("• **Авто-лечение**: " + "; ".join(auto_actions))
    lines.append(f"• **Решение**: {diagnosis.get('recommended_action')}")
    return "\n".join(lines)


def render_incidents_for_ground_truth(workspace: Path, *, max_age_s: float = 21600.0) -> str:
    """Summarize recent (<6h) LLM quota/health incidents for [LIVE OPERATIONAL GROUND TRUTH]."""
    path = workspace / "memory" / "llm_incidents.json"
    if not path.is_file():
        return ""
    try:
        items = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            return ""
        now = time.time()
        recent = [x for x in items if isinstance(x, dict) and (now - float(x.get("ts", 0))) <= max_age_s]
        if not recent:
            return ""
        tier = _active_tier_safe()
        lines = [
            f"- **Recent LLM Quota/Health Telemetry (`active_tier={tier}` — SELF-DIAGNOSIS ACTIVE)**:"
        ]
        for inc in recent[-3:]:
            lines.append(
                f"  - [{inc.get('ts_utc', '?')}] `{inc.get('kind')}` on `{inc.get('model')}` "
                f"(ctx≈`{int(inc.get('context_tokens') or 0):,}` tok): {inc.get('summary')}"
            )
        lines.append(
            "  - **Self-Healing Rule**: If you see `FREE_TPM_OVERFLOW` or heavy context (>35K tok on Free Tier), "
            "keep tool outputs concise (avoid dumping full files/logs) and recommend `/compact` or `/key paid` to the operator."
        )
        return "\n".join(lines)
    except Exception:
        return ""
