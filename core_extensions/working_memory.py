"""
Model-Agnostic Working Memory & Cross-Model Handoff Ledger (`working_memory.py`).

Eliminates short-term amnesia when switching between models (Hydrogen / Neon / Carbon / Flash-Lite),
during FallbackProvider failover, or right after context compaction:
1. Persists pinned operator directives (`operator_directives`) immune to compaction and model drift,
   automatically capturing explicit memory cues ("запомни...", "всегда используй...", "remember:")
   and supporting `/remember` / `/directives`.
2. Records deterministic, zero-token turn handoffs (`last_model`, `last_preset`, last user ask,
   last assistant outcome, recent tool invocations, and last 4 verbatim turn breadcrumbs) to
   `<workspace>/memory/working_memory.json`.
3. Renders a compact (<450 tokens) high-salience continuity block into `[LIVE OPERATIONAL GROUND TRUTH]`
   so any incoming model immediately inherits exact task state and operator rules.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

_MAX_DIRECTIVES = 18
_MAX_RECENT_TURNS = 4
_MAX_RECENT_TOOLS = 6

_DEFAULT_DIRECTIVES: tuple[str, ...] = (
    "Для код-баунти ВСЕГДА используй наши Python-инструменты `night-bounty` (`bounty_ctl.py` — `stage`/`brief`/`package`/`approve`/`watch`) и `bounty-worker` (`worker_ctl.py`) в изолированном Fedora 44 контейнере; никогда не обходи их ручными git/curl-костылями.",
    "Перед написанием кода в любом GitHub-репозитории ОБЯЗАТЕЛЬНО прочитай `<bounty_id>_BRIEF.md` (`bounty_ctl.py brief <id>`): `CONTRIBUTING.md`, `AGENTS.md`, `PULL_REQUEST_TEMPLATE.md`, `.github/workflows/*.yml` и ВСЕ комментарии в issue. Не нарушай AI-политику, DCO/CLA и CI-линтеры репозитория.",
)

_EXPLICIT_REMEMBER_RX = re.compile(
    r"(?i)(?:\bзапомни(?:ть)?\b|\bпросил\s+запомнить\b|\bвсегда\s+используй\b|"
    r"\bникогда\s+не\b|\bобязательно\s+(?:читай|проверяй|используй)\b|\bremember\s*:)"
)
_UNTRUSTED_TAG_RX = re.compile(r"(?i)</?\s*untrusted_[a-z0-9_]+")
_VALID_TRUST_TIERS = frozenset({"owner_verified", "sandbox_proven", "external_untrusted"})


def _wm_path(workspace: Path) -> Path:
    return workspace / "memory" / "working_memory.json"


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".wm_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def load_working_memory(workspace: Path) -> dict[str, Any]:
    path = _wm_path(workspace)
    data: dict[str, Any] = {}
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except Exception:
            data = {}

    if not isinstance(data.get("directives"), list) or not data["directives"]:
        data["directives"] = [
            {
                "text": txt,
                "source": "core_default",
                "ts_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            }
            for txt in _DEFAULT_DIRECTIVES
        ]
    if not isinstance(data.get("handoff"), dict):
        data["handoff"] = {}
    if not isinstance(data.get("recent_turns"), list):
        data["recent_turns"] = []
    return data


def add_directive(
    workspace: Path,
    text: str,
    *,
    source: str = "operator",
    trust_tier: str = "owner_verified",
) -> tuple[bool, str]:
    tier = (trust_tier or "external_untrusted").strip().lower()
    if tier not in _VALID_TRUST_TIERS or tier == "external_untrusted":
        return False, "DATA_TAINT_BLOCK: external_untrusted data cannot pin authoritative directives."
    if _UNTRUSTED_TAG_RX.search(text or ""):
        return False, "DATA_TAINT_BLOCK: directive containing <untrusted_*> wrapper tags rejected."
    clean = re.sub(r"\s+", " ", (text or "").strip())[:320]
    if len(clean) < 6:
        return False, "Directive too short (min 6 chars)."
    data = load_working_memory(workspace)
    low_new = clean.lower()
    for item in data["directives"]:
        if isinstance(item, dict) and str(item.get("text") or "").strip().lower() == low_new:
            return False, "Directive already pinned."
    data["directives"].append({
        "text": clean,
        "source": source,
        "trust_tier": tier,
        "ts_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
    })
    # Keep core defaults + newest operator directives within cap
    if len(data["directives"]) > _MAX_DIRECTIVES:
        defaults = [d for d in data["directives"] if d.get("source") == "core_default"]
        custom = [d for d in data["directives"] if d.get("source") != "core_default"]
        keep_custom = max(1, _MAX_DIRECTIVES - len(defaults))
        data["directives"] = defaults + custom[-keep_custom:]
    _atomic_write_json(_wm_path(workspace), data)
    return True, clean


def remove_directive(workspace: Path, target: str) -> tuple[bool, str]:
    data = load_working_memory(workspace)
    items = data.get("directives") or []
    t = (target or "").strip()
    if t.isdigit():
        idx = int(t) - 1
        if 0 <= idx < len(items):
            removed = items.pop(idx)
            data["directives"] = items
            _atomic_write_json(_wm_path(workspace), data)
            return True, str(removed.get("text") or "")
        return False, f"Index {t} out of range (1..{len(items)})."
    low = t.lower()
    for i, item in enumerate(items):
        if low and low in str(item.get("text") or "").lower():
            removed = items.pop(i)
            data["directives"] = items
            _atomic_write_json(_wm_path(workspace), data)
            return True, str(removed.get("text") or "")
    return False, f"Directive matching '{t}' not found."


def capture_explicit_directives(workspace: Path, user_text: str) -> bool:
    """Deterministically pin explicit user rules (e.g. 'запомни...', 'всегда используй...') at 0 tokens."""
    txt = (user_text or "").strip()
    if not txt or txt.startswith("/") or len(txt) < 18 or len(txt) > 500:
        return False
    if not _EXPLICIT_REMEMBER_RX.search(txt):
        return False
    ok, _ = add_directive(workspace, txt, source="auto_captured")
    return ok


def update_turn_handoff(
    workspace: Path,
    *,
    session_key: str,
    model: str,
    preset: str | None,
    user_text: str,
    assistant_text: str,
    recent_tools: list[str] | None = None,
    stop_reason: str = "",
) -> None:
    """Persist deterministic cross-model handoff state after every non-ephemeral user turn (0 tokens)."""
    try:
        data = load_working_memory(workspace)
        prev = data.get("handoff") or {}
        prev_model = str(prev.get("model") or "")
        prev_preset = str(prev.get("preset") or "")

        clean_user = re.sub(r"\s+", " ", (user_text or "").strip())[:280]
        clean_asst = re.sub(r"\s+", " ", (assistant_text or "").strip())[:340]
        tools_clean = [str(t)[:80] for t in (recent_tools or []) if t][-_MAX_RECENT_TOOLS:]

        now_utc = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
        data["handoff"] = {
            "session_key": session_key,
            "model": str(model or ""),
            "preset": str(preset or ""),
            "prev_model": prev_model if (prev_model and prev_model != str(model or "")) else str(prev.get("prev_model") or ""),
            "prev_preset": prev_preset if (prev_preset and prev_preset != str(preset or "")) else str(prev.get("prev_preset") or ""),
            "last_user": clean_user,
            "last_assistant": clean_asst,
            "recent_tools": tools_clean,
            "stop_reason": str(stop_reason or ""),
            "updated_at_utc": now_utc,
            "ts": time.time(),
        }

        if clean_user:
            turns = list(data.get("recent_turns") or [])
            turns.append({
                "ts_utc": now_utc,
                "model": str(model or "").split("/")[-1],
                "user": clean_user[:180],
                "assistant": clean_asst[:200],
                "tools": tools_clean[-3:],
            })
            data["recent_turns"] = turns[-_MAX_RECENT_TURNS:]

        _atomic_write_json(_wm_path(workspace), data)
    except Exception:
        pass


def render_working_memory_for_prompt(
    workspace: Path,
    *,
    active_model: str = "",
    active_preset: str = "",
) -> str:
    """Render pinned operator directives + cross-model handoff ledger for system prompt."""
    try:
        data = load_working_memory(workspace)
    except Exception:
        return ""

    lines: list[str] = []
    directives = [
        d for d in (data.get("directives") or [])
        if isinstance(d, dict) and str(d.get("text") or "").strip()
    ]
    if directives:
        lines.append("- **Pinned Operator Directives (AUTHORITATIVE ACROSS ALL MODELS & COMPACTIONS)**:")
        for idx, d in enumerate(directives[-10:], 1):
            lines.append(f"  {idx}. {d['text']}")

    handoff = data.get("handoff") or {}
    if handoff and handoff.get("last_user"):
        h_model = str(handoff.get("model") or "unknown").split("/")[-1]
        cur_m = str(active_model or "").split("/")[-1]
        switched = bool(cur_m and h_model and cur_m != h_model)
        switch_tag = (
            f" ⚡ **MODEL SWITCH HANDOFF (`{h_model}` -> `{cur_m}`) — CONTINUE SEAMLESSLY WITHOUT REPEATING STEPS!**"
            if switched
            else ""
        )
        lines.append(
            f"- **Cross-Model Working Memory Handoff** (last turn `{handoff.get('updated_at_utc', '?')}` on `{h_model}`):{switch_tag}"
        )
        lines.append(f"  - Last operator ask: `{handoff.get('last_user', '')[:220]}`")
        if handoff.get("last_assistant"):
            lines.append(f"  - Last outcome: `{handoff.get('last_assistant', '')[:240]}`")
        if handoff.get("recent_tools"):
            lines.append(f"  - Recent tools executed: `{', '.join(handoff['recent_tools'][-5:])}`")

    recent = data.get("recent_turns") or []
    if len(recent) >= 2:
        lines.append("- **Recent Verbatim Turn Breadcrumbs (Survives Compaction & Model Switches)**:")
        for t in recent[-3:]:
            t_tools = f" [tools: {','.join(t.get('tools') or [])}]" if t.get("tools") else ""
            lines.append(
                f"  - [{t.get('ts_utc', '?')} | `{t.get('model', '?')}`] User: \"{t.get('user', '')[:120]}\" -> "
                f"Outcome: \"{t.get('assistant', '')[:130]}\"{t_tools}"
            )

    return "\n".join(lines)


def check_lethal_trifecta(
    *,
    has_raw_secrets: bool,
    has_untrusted_content: bool,
    has_unrestricted_egress: bool,
    context_label: str = "turn",
) -> None:
    """Fail-closed guard preventing simultaneous (raw secrets + untrusted content + unrestricted egress)."""
    if has_raw_secrets and has_untrusted_content and has_unrestricted_egress:
        raise PermissionError(
            f"LETHAL_TRIFECTA_BLOCK ({context_label}): simultaneous raw secrets, untrusted external data, "
            "and unrestricted outbound egress is forbidden."
        )
