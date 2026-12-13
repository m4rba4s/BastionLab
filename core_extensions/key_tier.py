"""Runtime Dual-Key Tier Manager (Free Tier <-> Paid Tier hot-switch + 402 Auto-Shield)."""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

_LOCK = threading.Lock()
_CACHE_MTIME: float = -1.0
_CACHE_DATA: dict[str, Any] = {}
_SWITCH_EPOCH: float = 0.0
_SECRET_RX = re.compile(
    r"(AQ\.[A-Za-z0-9._-]{12,}|AIza[A-Za-z0-9._-]{20,}|gh[pousr]_[A-Za-z0-9_]{16,}|Bearer\s+[A-Za-z0-9._-]{18,})"
)


def redact_api_secrets(text: str | None) -> str:
    if not text:
        return ""
    return _SECRET_RX.sub("[REDACTED_SECRET]", text)


def _vault_path() -> Path:
    env_override = os.environ.get("NANOBOT_GEMINI_KEYS_FILE", "").strip()
    if env_override:
        return Path(env_override)
    for cand in (
        Path("/home/nanobot/.nanobot/.gemini_keys.json"),
        Path("${BASTION_DIR:-/opt/bastionlab}/data/.gemini_keys.json"),
    ):
        if cand.parent.is_dir():
            return cand
    return Path("/home/nanobot/.nanobot/.gemini_keys.json")


def mask_key(key: str | None) -> str:
    k = (key or "").strip()
    if len(k) <= 10:
        return "(not set)" if not k else "***"
    return f"{k[:6]}…{k[-6:]}"


def load_key_vault() -> dict[str, Any]:
    global _CACHE_MTIME, _CACHE_DATA, _SWITCH_EPOCH
    path = _vault_path()
    with _LOCK:
        try:
            st = path.stat()
        except OSError:
            return {
                "active_tier": "free",
                "auto_failover_to_free": True,
                "keys": {"free": os.environ.get("GEMINI_API_KEY", ""), "paid": ""},
            }
        if st.st_mtime != _CACHE_MTIME:
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    _CACHE_DATA = raw
                    _CACHE_MTIME = st.st_mtime
                    _SWITCH_EPOCH = st.st_mtime
            except Exception:
                pass
        return dict(_CACHE_DATA)


def save_key_vault(payload: dict[str, Any]) -> None:
    global _CACHE_MTIME, _CACHE_DATA, _SWITCH_EPOCH
    path = _vault_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    with _LOCK:
        fd, tmp_name = tempfile.mkstemp(prefix=".gkeys_", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
            st = path.stat()
            _CACHE_DATA = dict(payload)
            _CACHE_MTIME = st.st_mtime
            _SWITCH_EPOCH = st.st_mtime
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def get_key_switch_epoch() -> float:
    load_key_vault()
    return _SWITCH_EPOCH


def get_active_tier() -> str:
    data = load_key_vault()
    tier = str(data.get("active_tier") or "free").lower()
    return tier if tier in ("free", "paid") else "free"


def resolve_gemini_api_key(fallback_key: str | None = None) -> str:
    data = load_key_vault()
    keys = data.get("keys") if isinstance(data.get("keys"), dict) else {}
    tier = str(data.get("active_tier") or "free").lower()
    chosen = str(keys.get(tier) or "").strip()
    if chosen:
        return chosen
    other = str(keys.get("free" if tier == "paid" else "paid") or "").strip()
    return other or (fallback_key or "").strip()


def set_active_tier(tier: str) -> dict[str, Any]:
    norm = tier.strip().lower()
    if norm not in ("free", "paid"):
        raise ValueError(f"Unknown tier '{tier}' (expected 'free' or 'paid')")
    data = load_key_vault()
    keys = dict(data.get("keys") or {})
    if not str(keys.get(norm) or "").strip():
        raise ValueError(f"No API key configured for '{norm}' tier. Set it via `/key set {norm} <API_KEY>`.")
    data["active_tier"] = norm
    save_key_vault(data)
    return data


def update_tier_key(tier: str, api_key: str, activate: bool = True) -> dict[str, Any]:
    norm = tier.strip().lower()
    if norm not in ("free", "paid"):
        raise ValueError("Tier must be 'free' or 'paid'")
    clean_key = api_key.strip()
    if len(clean_key) < 16:
        raise ValueError("API key looks too short")
    data = load_key_vault()
    keys = dict(data.get("keys") or {})
    keys[norm] = clean_key
    data["keys"] = keys
    if activate:
        data["active_tier"] = norm
    save_key_vault(data)
    return data


def auto_demote_paid_on_depletion(error_text: str | None) -> bool:
    """If 'paid' tier hits 402/403 billing depletion, auto-switch to 'free' key to keep Jenny alive."""
    msg = (error_text or "").lower()
    if not any(
        tok in msg
        for tok in (
            "prepayment credits are depleted",
            "outstanding balance",
            '"code": 402',
            "'code': 402",
            "in arrears",
        )
    ):
        return False
    data = load_key_vault()
    if str(data.get("active_tier") or "").lower() != "paid":
        return False
    if not data.get("auto_failover_to_free", True):
        return False
    keys = data.get("keys") if isinstance(data.get("keys"), dict) else {}
    free_key = str(keys.get("free") or "").strip()
    if not free_key or free_key == str(keys.get("paid") or "").strip():
        return False
    data["active_tier"] = "free"
    data["last_auto_demote_reason"] = "Paid key depleted (402/403) -> auto-switched to Free Tier"
    save_key_vault(data)
    return True


def set_auto_tier_switch(enabled: bool) -> dict[str, Any]:
    """Toggle automatic Paid <-> Free <-> Paid key switching."""
    data = load_key_vault()
    data["auto_failover_to_free"] = bool(enabled)
    data["auto_promote_to_paid"] = bool(enabled)
    save_key_vault(data)
    return data


def auto_promote_paid_if_recovered(
    *,
    force: bool = False,
    min_interval_s: float = 1800.0,
    model: str = "gemini-4-neon",
    timeout: float = 6.0,
) -> tuple[bool, str]:
    """If currently on 'free' tier and a distinct 'paid' key exists, probe Paid (rate-limited) and auto-promote on HTTP 200."""
    import time

    data = load_key_vault()
    if str(data.get("active_tier") or "free").lower() != "free":
        return False, "already_paid"
    if not force and not data.get("auto_promote_to_paid", True):
        return False, "auto_promote_disabled"
    keys = data.get("keys") if isinstance(data.get("keys"), dict) else {}
    paid_key = str(keys.get("paid") or "").strip()
    free_key = str(keys.get("free") or "").strip()
    if not paid_key or paid_key == free_key:
        return False, "no_distinct_paid_key"

    now = time.time()
    last_probe = float(data.get("last_paid_probe_ts") or 0.0)
    if not force and (now - last_probe) < min_interval_s:
        return False, "probe_cooldown"

    status = probe_key_health(paid_key, model=model, timeout=timeout)
    data["last_paid_probe_ts"] = round(now, 1)
    data["last_paid_probe_status"] = status
    if status.startswith("🟢 ONLINE"):
        data["active_tier"] = "paid"
        data["last_auto_promote_utc"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now))
        save_key_vault(data)
        return True, status

    save_key_vault(data)
    return False, status


def probe_key_health(api_key: str, model: str = "gemini-4-hydrogen", timeout: float = 8.0) -> str:
    k = (api_key or "").strip()
    if not k:
        return "⚪ не задан"
    req = urllib.request.Request(
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        data=json.dumps({
            "model": model,
            "messages": [{"role": "user", "content": "OK"}],
            "max_tokens": 6,
        }).encode("utf-8"),
        headers={"Authorization": f"Bearer {k}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return f"🟢 ONLINE (`HTTP {resp.status}` на `{model}`)"
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "ignore").lower()
        if exc.code == 402 or "prepayment credits are depleted" in body:
            return "🔴 ПУСТОЙ БАЛАНС (`HTTP 402` — 0.00€)"
        if exc.code == 403 and "outstanding balance" in body:
            return "🔴 ЗАМОРОЖЕН БИЛЛИНГ (`HTTP 403` — неоплаченный счёт)"
        if exc.code == 429:
            if "limit: 20" in body or "per day" in body:
                return "🟡 ДНЕВНОЙ ЛИМИТ FREE TIER (`429` на Hydrogen, но `flash-lite` активен)"
            if "limit: 0" in body:
                return f"🟡 FREE TIER (`{model}` недоступен, `Hydrogen`/`flash-lite` активны)"
            return "🟡 RATE LIMIT (`HTTP 429`)"
        return f"🔴 ОШИБКА (`HTTP {exc.code}`)"
    except Exception as exc:
        return f"⚠️ ТАЙМАУТ/СЕТЬ (`{type(exc).__name__}`)"
