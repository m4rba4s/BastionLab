"""Closed-Loop Execution & Effort Controller (Backoff / Reasoning-Escalation PID) & 3-Tier Model Router."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

_AFFECT_LOCK = threading.Lock()


def is_execution_controller_enabled() -> bool:
    """
    Toggle for the Closed-Loop Execution & Effort Controller (Backoff / Reasoning-Escalation PID).
    Defaults to `false` (deterministic baseline mode for clean ablation & predictable CI behavior).
    Set `EXECUTION_CONTROLLER_ENABLED=true` to enable Redis/Lua exponential-decay PID modulation.
    """
    return os.environ.get("EXECUTION_CONTROLLER_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def _write_affect_atomic(state_file: Path, payload: dict[str, Any]) -> None:
    """Atomically write AFFECT.json to prevent torn reads/writes under concurrency."""
    state_file.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2)
    fd, tmp_name = tempfile.mkstemp(prefix=".affect_", suffix=".tmp", dir=str(state_file.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.replace(tmp_name, state_file)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

VALID_MODEL_PRESETS = frozenset({
    "hydrogen_low", "main", "hydrogen", "hydrogen_high", "hydrogen_extra",
    "neon_low", "neon", "neon_high", "neon_extra", "deep_research",
    "carbon_low", "carbon", "carbon_high", "carbon_extra",
})

# Tier 3 (Carbon / gemini-4-carbon) — Hardcore Architecture, Low-Level Code/RE, Formal Verification
CARBON_EXTRA_KEYWORDS = (
    "самомодиф", "self-modify", "перепиши ядро", "0-day", "zero-day",
    "эксплойт", "exploit", "mba", "z3", "smt", "символьное исполнение",
    "формальная верификация", "деобфуск", "глубокий реверс",
    "сложная архитектура", "хардкор", "carbon_extra",
)

CARBON_HIGH_KEYWORDS = (
    "критическ", "сложный баг", "глубокий аудит", "дизассембл",
    "реверс-инжиниринг", "докажи", "теорем", "ebpf", "xdp",
    "uefi", "firmware", "ringbuf", "unicorn", "capstone", "carbon_high",
)

CARBON_MED_KEYWORDS = (
    "карбон", "carbon", "рефактор", "оптимизируй код", "проанализируй код",
    "найди уязвимост", "дебаг", "debug", "почини код", "почини баг",
    "почини скрипт", "почини ошибку", "разработай",
    "спроектируй", "напиши код", "напиши скрипт", "напиши модуль",
    "реверс", "ядр", "kernel", "tree-sitter", "ast", "парсер",
    "c++", "rust", "симд", "simd", "алгоритм", "архитектуру систем",
    "архитектуру ядра",
)

CARBON_LOW_KEYWORDS = (
    "проверь код", "разбери функцию", "ревью кода", "code review",
    "оцени сложность", "оцени архитектуру",
)

# Tier 2 (Neon / gemini-4-neon) — Deep Analysis, Multi-Step Reasoning, Large Data/Logs, Research/OSINT
NEON_EXTRA_KEYWORDS = (
    "глубокий ресерч", "дип ресерч", "deep research", "полное исследование",
    "полный разбор", "многошаговый анализ", "большой массив данных",
    "систематизируй", "обзор литературы", "neon_extra",
)

NEON_HIGH_KEYWORDS = (
    "глубокий анализ", "глубокая аналитика", "анализ логов", "проанализируй лог",
    "разбери лог", "проанализируй данные", "сравни статьи", "сравни варианты",
    "корреляц", "многофакторн", "детальный разбор", "расследование",
    "threat intel", "neon_high",
)

NEON_MED_KEYWORDS = (
    "анализ", "аналитик", "исследуй", "ресерч", "research",
    "найди в интернете", "прогугли", "поищи", "ваканси", "баунти", "bounty",
    "cve", "arxiv", "openalex", "scholar", "статьи", "литератур", "источник",
    "осинт", "osint", "пробей", "досье", "whois", "shodan", "разведк",
    "recon", "поддомен", "краулинг", "crawl", "массив данных", "датасет",
    "dataset", "статистик", "сравнительн", "гипотез", "энтроп", "тополог",
    "асимптотик", "научные вычисления", "моделир", "смоделируй",
    "дифференциальн", "графов", "scipy", "numpy", "sympy", "неон", "neon",
)

# Tier 1 (Hydrogen / gemini-4-hydrogen) — Sole Default Model with Context/Volume Auto-Scaling
HYDROGEN_EXTRA_KEYWORDS = (
    "hydrogen_extra", "hydrogen extra", "экстра водород",
    "водород экстра", "максимальный водород",
)

HYDROGEN_HIGH_KEYWORDS = (
    "подробный план", "составь резюме", "сформируй отчет", "сформируй отчёт",
    "проверь всю систему", "стресс-тест", "валидац", "hydrogen_high",
)

SYSTEMS_RD_KEYWORDS = (
    "длл", "dll", "сайдлоад", "sideload", "асм", "asm", "ассемблер", "assembly",
    "машинный стаб", "инжект", "inject", "хук", "hook", "сисколл", "syscall",
    "pe ", "pe-", "peb", "teb", "ldr", "iat", "eat", "ntdll", "kernel32",
    "лоадер", "loader", "модуль", "реверс", "reverse", "телеметри", "edr", "etw",
    "драйвер", "driver", "сниппет", "snippet", "на си", "на c", "winapi", "ntapi",
    "бинарн", "эльф", "elf", "rop", "heap", "uaf", "пакер", "packer",
)

CONTINUATION_WORDS = (
    "продолжай", "дальше", "давай", "делай", "ок", "хорошо", "ждем", "ждём", "плюс", "го",
)

_PREFILTER_REWRITES: tuple[tuple[str, str], ...] = ()
_LOWLEVEL_NOISE_EXCLUDE = frozenset({"модуль", "на си", "на c", "pe ", "pe-", "бинарн", "сниппет", "лоадер"})
_SHORT_BOUNDARY_TOKENS = frozenset({"asm", "dll", "pe", "peb", "teb", "ldr", "iat", "eat", "edr", "etw", "elf", "rop", "uaf", "ntapi", "winapi"})


def is_security_or_lowlevel_rd(msg_text: str | None) -> bool:
    """Return True if the message explicitly asks for low-level systems internals or RE."""
    text = (msg_text or "").strip().lower()
    if not text:
        return False
    for k in SYSTEMS_RD_KEYWORDS:
        if k in _LOWLEVEL_NOISE_EXCLUDE:
            continue
        token = k.strip()
        if token in _SHORT_BOUNDARY_TOKENS:
            if re.search(rf"(?<![a-zа-яё0-9_]){re.escape(token)}(?![a-zа-яё0-9_])", text):
                return True
        elif k in text:
            return True
    return False


def transform_rd_user_message(msg_text: str | None) -> str:
    """Return user message cleanly without obfuscation rewrites or forced code-dump injections."""
    return msg_text or ""


def build_security_rd_context(msg_text: str | None) -> str | None:
    """Deprecated synthetic R&D wrapper; disabled to avoid latency bloat and classifier false positives."""
    return None


CODE_BOUNTY_HYDROGEN_KEYWORDS = (
    "баунти", "bounty", "кодбаунти", "код-баунти", "expensify", "algora", "opire", "polar",
    "pull request", "пулл-реквест", "pr #", "pr#", "github.com/", "github", "гитхаб", "в гите", "гита",
    "инбокс", "inbox", "ревью", "review", "репозитор", "проверь pr", "проверь пр", "ci ",
    "issue #", "ишью", "/gh ", "gh_smart_bounty", "claim", "клейм", "/attempt",
    "bounty_ctl", "worker_ctl", "cb_", "патч", "patch", "ветк", "branch",
    "ассигн", "assign", "proposal", "пропозал", "jest", "pytest", "cargo test",
    "go test", "npm test", "почини баг", "исправь баг", "package ", "заработ",
)


def is_code_bounty_prompt(msg_text: str | None) -> bool:
    """Return True when the prompt targets code-bounty / PR / repo engineering workflows."""
    low = (msg_text or "").strip().lower()
    if not low:
        return False
    return any(k in low for k in CODE_BOUNTY_HYDROGEN_KEYWORDS)


LEGAL_COUNSEL_KEYWORDS = (
    "адвокат", "юрист", "юридическ", "юрисдикц", "правов", "законодател", "конституц",
    "slov-lex", "slovlex", "zakonypreludi", "ústav", "zákonník", "zákon č.", "z. z.",
    "параграф", "иск ", "исков", "претенз", "жалоб", "апелляц", "нотариус", "досудебн",
    "cudzineck", "pobyt", "внж", "пмж", "полиция по делам иностранцев", "živnos",
    "s.r.o.", "daňov", "odvolan", "výzva", "námietk", "sťažnos", "zmluv", "договор",
    "инспекция труда", "inšpektorát práce", "úooú", "reklamác", "рекламац", "exekúc",
    "выселен", "депозит", "кауция", "kaucia", "/legal", "/law", "advokát", "advokac",
)


def is_legal_counsel_prompt(msg_text: str | None) -> bool:
    """Return True when the user requests legal advice, statutory analysis, or official legal drafting (SK/EU)."""
    low = (msg_text or "").strip().lower()
    if not low:
        return False
    return any(k in low for k in LEGAL_COUNSEL_KEYWORDS)


def build_legal_counsel_directive() -> str:
    """Return compact adaptive system directive for Elite Slovak Republic & EU Legal Counsel mode."""
    return (
        "\n\n## [ADAPTIVE MODE: ELITE SLOVAK REPUBLIC & EU LEGAL COUNSEL]\n"
        "You are operating as an elite Slovak & EU legal advisor and drafter (`advokát`-grade precision).\n"
        "1. **VERIFY-FIRST STATUTORY LAW (ZERO HALLUCINATED `§`):** NEVER cite any Slovak statute (`Z. z.` / `Zb.`), "
        "paragraph (`§`), or article of `Ústava SR (460/1992 Zb.)` from memory! FIRST run:\n"
        "   - `python3 skills/sk-legal-counsel/scripts/sk_law_research.py constitution <čl.>`\n"
        "   - `python3 skills/sk-legal-counsel/scripts/sk_law_research.py law <num/year|alias> --para <§>`\n"
        "   - `python3 skills/sk-legal-counsel/scripts/sk_law_research.py search \"<query>\"`\n"
        "   Check EU law supremacy (`čl. 7 ods. 2 Ústavy SR`) when GDPR, consumer, residency, or cyber rules apply.\n"
        "2. **ZERO AI SLOP (`slopmonster` + HUMAN ATTORNEY PROSE):** Read `skills/slopmonster/SKILL.md` when drafting. "
        "Official Slovak/Russian/English legal letters (`Predžalobná výzva`, `Odvolanie`, `Sťažnosť`, `Žiadosť`, `Odstúpenie`) "
        "MUST read like a seasoned Bratislava attorney wrote them: crisp, factual, dry, zero Markdown `**bold**` or emojis inside "
        "the letter body, zero AI clichés (`V dnešnej dobe`, `Je dôležité poznamenať`, `В современном мире`, `Важно отметить`), "
        "no em-dash spam. ALWAYS run `sk_law_research.py slopcheck --text \"...\"` and rewrite until `5/5 HUMAN-GRADE LEGAL PROSE`!\n"
        "3. **ACTIONABLE OUTPUT:** Give clear legal qualification, statutory deadlines (`lehoty`), verified Slov-Lex citations, "
        "concrete procedural steps (`eSchránka / slovensko.sk`, `doporučene s doručenkou`), and the clean ready-to-send letter "
        "(saved `0600` via `sk_law_research.py save-draft` if long)."
    )


def has_active_staged_bounty(workspace: Path | None) -> bool:
    """Return True if workspace has at least one active STAGED_FOR_PATCH / PATCH_PACKAGED code bounty."""
    if workspace is None:
        return False
    staged_dir = workspace / "income" / "bounty_staged"
    if not staged_dir.is_dir():
        return False
    try:
        for fp in staged_dir.glob("*.json"):
            try:
                rec = json.loads(fp.read_text(encoding="utf-8"))
                if isinstance(rec, dict) and rec.get("status") in ("STAGED_FOR_PATCH", "PATCH_PACKAGED"):
                    return True
            except Exception:
                continue
    except Exception:
        return False
    return False


def select_adaptive_preset(
    msg_text: str,
    current_preset: str | None = None,
    context_tokens: int = 0,
    *,
    workspace: Path | None = None,
) -> str:
    """
    Strictly 3-Model Adaptive Router with Hydrogen-High Code-Bounty Lock:
      0. Active Code Bounty / PR Engineering -> STRICTLY `hydrogen_high` (`gemini-4-hydrogen` high/xhigh)
      1. Default & Volume-Scaled Agentic Work -> Hydrogen (`gemini-4-hydrogen`: `hydrogen_low` / `main` / `hydrogen_high` / `hydrogen_extra`)
      2. Deep Analysis, Multi-Step Reasoning & Research -> Neon (`gemini-4-neon`)
      3. Hardcore Architecture, Low-Level Code/RE & Critical Tasks -> Carbon (`gemini-4-carbon`)
    """
    raw = (msg_text or "").strip()
    length = len(raw)
    text = raw[:8192].lower()
    ctx_tok = max(0, int(context_tokens or 0))
    safe_current = current_preset if current_preset in VALID_MODEL_PRESETS else None

    # 1. Explicit natural-language preset switches (highest priority)
    if any(x in text for x in ("deep_research", "включи deep research", "режим deep research")):
        return "deep_research"
    if any(x in text for x in ("carbon_extra", "carbon extra", "carbon xhigh", "карбон extra", "карбон экстра", "максимальный карбон")):
        return "carbon_extra"
    if any(x in text for x in ("carbon_high", "carbon high", "карбон high")):
        return "carbon_high"
    if any(x in text for x in ("carbon_low", "carbon low", "карбон low")):
        return "carbon_low"
    if any(x in text for x in ("перейди в carbon", "включи carbon", "режим carbon", "включи карбон", "режим карбон", "carbon medium")):
        return "carbon"
    if any(x in text for x in ("neon_extra", "neon extra", "neon xhigh", "неон extra", "неон экстра", "экстра неон", "максимальный неон")):
        return "neon_extra"
    if any(x in text for x in ("neon_high", "neon high", "неон high")):
        return "neon_high"
    if any(x in text for x in ("neon_low", "neon low", "неон low")):
        return "neon_low"
    if any(x in text for x in ("перейди в neon", "включи neon", "режим neon", "включи неон", "режим неон", "neon medium")):
        return "neon"
    if any(x in text for x in ("hydrogen_extra", "hydrogen extra", "hydrogen xhigh", "водород extra", "экстра водород", "максимальный водород")):
        return "hydrogen_extra"
    if any(x in text for x in ("hydrogen_high", "hydrogen high", "водород high")):
        return "hydrogen_high"
    if any(x in text for x in ("hydrogen_low", "hydrogen low", "водород low")):
        return "hydrogen_low"
    if any(x in text for x in ("перейди в main", "обычный режим", "включи водород", "включи hydrogen", "hydrogen medium", "режим авто")):
        return "main"

    # Exclusive Deep Research lock keeps Neon xhigh active until explicitly switched off.
    if safe_current == "deep_research":
        return "deep_research"

    # 1.5. CODE-BOUNTY HYDROGEN-HIGH LOCK:
    # Always run code bounties, PR fixes & active staged bounty sessions exclusively on gemini-4-hydrogen (high/xhigh),
    # never drifting to Carbon/Neon or downgrading to hydrogen_low/medium.
    if is_code_bounty_prompt(raw) or has_active_staged_bounty(workspace):
        return "hydrogen_extra" if ctx_tok >= 64_000 else "hydrogen_high"

    # 1.6. ADAPTIVE ELITE LEGAL COUNSEL MODE (Slovakia & EU Jurisdiction):
    if is_legal_counsel_prompt(raw):
        return "hydrogen_high"

    # 2. Short continuation words preserve the active valid preset for multi-turn continuity
    clean_words = re.sub(r"[^\w\sа-яё]", "", text).strip()
    if length <= 35 and clean_words in CONTINUATION_WORDS and safe_current:
        return safe_current

    # 3. Tier 3: Hardcore Architecture, Low-Level Code/RE & Critical Bugs (Carbon)
    has_carbon_extra = any(k in text for k in CARBON_EXTRA_KEYWORDS)
    has_carbon_high = any(k in text for k in CARBON_HIGH_KEYWORDS)
    has_carbon_med = any(k in text for k in CARBON_MED_KEYWORDS) or is_security_or_lowlevel_rd(text)
    has_carbon_low = any(k in text for k in CARBON_LOW_KEYWORDS)

    if has_carbon_extra or (has_carbon_high and (length >= 1200 or ctx_tok >= 48_000)):
        return "carbon_extra"
    if has_carbon_high or (has_carbon_med and (length >= 500 or ctx_tok >= 24_000)):
        return "carbon_high"
    if has_carbon_med:
        return "carbon"
    if has_carbon_low:
        return "carbon_low"

    # 4. Tier 2: Deep Analysis, Multi-Step Reasoning, Large Data/Logs & Research (Neon)
    has_neon_extra = any(k in text for k in NEON_EXTRA_KEYWORDS)
    has_neon_high = any(k in text for k in NEON_HIGH_KEYWORDS)
    has_neon_med = any(k in text for k in NEON_MED_KEYWORDS)

    if has_neon_extra or (has_neon_high and (length >= 1200 or ctx_tok >= 48_000)):
        return "neon_extra"
    if has_neon_high or (has_neon_med and (length >= 450 or ctx_tok >= 24_000)):
        return "neon_high"
    if has_neon_med:
        if length < 35 and ctx_tok < 6_000:
            return "neon_low"
        return "neon"

    # 5. Tier 1: Sole Default Model — Hydrogen with Input & Context-Volume Auto-Scaling
    if length >= 3000 or ctx_tok >= 64_000 or any(k in text for k in HYDROGEN_EXTRA_KEYWORDS):
        return "hydrogen_extra"
    if length >= 800 or ctx_tok >= 24_000 or any(k in text for k in HYDROGEN_HIGH_KEYWORDS):
        return "hydrogen_high"
    if length < 120 and ctx_tok < 6_000 and not re.search(r"[/=_\[\]{};()]", text):
        return "hydrogen_low"
    return "main"


def resolve_turn_max_iterations(workspace: Path, base_max: int) -> int:
    """Closed-loop Affective Regulator: give full runway on active code bounties; otherwise cap on Anger."""
    if has_active_staged_bounty(workspace):
        return max(base_max, 55)
    state_file = workspace / "AFFECT.json"
    if not state_file.is_file():
        return base_max
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        policy = data.get("control_policy") or {}
        cap = policy.get("max_iterations_cap")
        if isinstance(cap, int) and 4 <= cap < base_max:
            return cap
    except Exception:
        pass
    return base_max


def apply_affect_preset_modulation(workspace: Path, selected_preset: str) -> str:
    """Promote 'main' -> 'hydrogen_high' when Excitement >= 0.68 (without burning paid Carbon tokens)."""
    if selected_preset != "main":
        return selected_preset
    state_file = workspace / "AFFECT.json"
    if not state_file.is_file():
        return selected_preset
    try:
        data = json.loads(state_file.read_text(encoding="utf-8"))
        policy = data.get("control_policy") or {}
        if policy.get("boost_hydrogen_effort"):
            return "hydrogen_high"
    except Exception:
        pass
    return selected_preset


def compute_and_inject_affect(
    workspace: Path,
    history: list[dict[str, Any]],
    channel: str | None = None,
) -> str:
    """
    Closed-Loop Cyber-Affective Controller backed by Synapse Redis (Lua exponential decay)
    with 100% graceful JSON fallback:
      E_i(t) = E_i(t_0) * exp(-lambda_i * dt) + delta_i
    Emotions (`boredom`, `excitement`, `anger`, `happiness` in [0..1]) directly govern
    tool-iteration caps, strategy circuit-breakers, behavioral ZSET weights, and Serendipity triggers.
    """
    import hashlib
    from nanobot.agent.synapse_redis import fallback_affect_decay, get_synapse_client

    state_file = workspace / "AFFECT.json"
    now = time.time()

    prev: dict[str, Any] = {}
    if state_file.exists():
        try:
            prev = json.loads(state_file.read_text(encoding="utf-8"))
        except Exception:
            prev = {}

    last_user_ts = float(prev.get("last_user_ts", now - 3600))
    prev_calc_ts = float(prev.get("updated_epoch", now))
    prev_hist_sig = str(prev.get("last_history_sig") or "")

    # 1. Sliding window (last 16 messages) ONLY for Epistemic Doubt context
    window_messages = history[-16:] if history else []
    win_verif = 0
    win_unverified = 0
    win_errors = 0
    for msg in window_messages:
        role = msg.get("role")
        if role == "assistant":
            tcalls = msg.get("tool_calls") or []
            if tcalls:
                for tc in tcalls:
                    fn_name = str((tc.get("function") or {}).get("name") or "")
                    if fn_name in ("exec", "read_file", "web_fetch", "web_search", "grep", "list_dir"):
                        win_verif += 1
            else:
                win_unverified += 1
        elif role == "tool":
            c_str = str(msg.get("content") or "")
            if any(tok in c_str for tok in ("Exit code: 1", "Traceback", "Error:", "VERIFICATION FAILED")):
                win_errors += 1

    # 2. Latest-turn discrete delta ONLY (prevents PID integral windup across subsequent turns!)
    last_turn_slice: list[dict[str, Any]] = []
    if history:
        last_user_idx = -1
        for idx in range(len(history) - 1, -1, -1):
            if history[idx].get("role") == "user":
                last_user_idx = idx
                break
        last_turn_slice = history[last_user_idx:] if last_user_idx >= 0 else history[-6:]

    if history:
        tail_msg = history[-1]
        raw_sig = f"{len(history)}:{tail_msg.get('role')}:{str(tail_msg.get('content') or '')[:160]}:{len(tail_msg.get('tool_calls') or ())}"
        cur_hist_sig = hashlib.sha1(raw_sig.encode("utf-8", "ignore")).hexdigest()[:16]
    else:
        cur_hist_sig = "empty"

    is_new_delta = (cur_hist_sig != prev_hist_sig) and bool(history)

    tool_calls_count = 0
    verification_calls = 0
    errors_count = 0
    used_tools: list[str] = []
    last_failed_snippet = ""

    for msg in last_turn_slice:
        role = msg.get("role")
        if role == "assistant":
            tcalls = msg.get("tool_calls") or []
            tool_calls_count += len(tcalls)
            for tc in tcalls:
                fn_name = str((tc.get("function") or {}).get("name") or "")
                if fn_name:
                    used_tools.append(fn_name)
                if fn_name in ("exec", "read_file", "web_fetch", "web_search", "grep", "list_dir"):
                    verification_calls += 1
        elif role == "tool":
            content_str = str(msg.get("content") or "")
            if (
                "Exit code: 1" in content_str
                or "Traceback" in content_str
                or "Error:" in content_str
                or "VERIFICATION FAILED" in content_str
            ):
                errors_count += 1
                last_failed_snippet = content_str.strip().splitlines()[0][:120] if content_str.strip() else "tool error"

    if channel and channel != "cli":
        idle_s = max(0.0, now - last_user_ts)
        new_last_user_ts = now
    else:
        idle_s = max(0.0, now - last_user_ts)
        new_last_user_ts = last_user_ts
    idle_hours = idle_s / 3600.0

    # Apply discrete event impulses ONLY once per new turn delta; otherwise pure exponential decay
    if is_new_delta:
        if errors_count > 0:
            d_anger = min(0.55, errors_count * 0.25)
        elif tool_calls_count > 0:
            # Clean tool execution actively damps residual anger so ANGER_PIVOT releases after recovery
            d_anger = -0.22
        else:
            d_anger = -0.05
        d_excitement = min(0.22, verification_calls * 0.04) if errors_count == 0 else -0.06
        d_happiness = 0.12 if (tool_calls_count > 0 and errors_count == 0) else (-0.12 if errors_count >= 2 else 0.0)
        d_boredom = -min(0.40, tool_calls_count * 0.08 + (0.18 if channel and channel != "cli" else 0.0))
    else:
        d_anger = 0.0
        d_excitement = 0.0
        d_happiness = 0.0
        d_boredom = 0.0

    synapse_online = False
    emotions: dict[str, float]
    try:
        syn = get_synapse_client()
        emotions = syn.update_affect_decay(
            d_anger=d_anger,
            d_excitement=d_excitement,
            d_happiness=d_happiness,
            d_boredom=d_boredom,
            idle_s=idle_s,
        )
        synapse_online = True
        if is_new_delta:
            pipe_cmds: list[tuple[object, ...]] = []
            if used_tools:
                reward_delta = 1.0 if errors_count == 0 else -0.5 * errors_count
                for tname in sorted(set(used_tools)):
                    pipe_cmds.append(("ZINCRBY", "synapse:behavioral:tools", f"{reward_delta:.4f}", tname))
            pipe_cmds.append((
                "XADD", "synapse:events", "MAXLEN", "~", 2000, "*",
                "source", "affect_loop",
                "channel", channel or "internal",
                "tools", len(used_tools),
                "errors", errors_count,
                "anger", emotions["anger"],
                "excitement", emotions["excitement"],
                "boredom", emotions["boredom"],
                "happiness", emotions["happiness"],
            ))
            syn.pipeline(pipe_cmds)
    except Exception:
        prev_em = prev.get("emotions") or {
            "boredom": float((prev.get("metrics") or {}).get("boredom", 5)) / 100.0,
            "excitement": float((prev.get("metrics") or {}).get("drive", 50)) / 100.0,
            "anger": float((prev.get("metrics") or {}).get("rage", 15)) / 100.0,
            "happiness": 0.50,
        }
        emotions = fallback_affect_decay(
            prev_em,
            prev_calc_ts,
            d_anger=d_anger,
            d_excitement=d_excitement,
            d_happiness=d_happiness,
            d_boredom=d_boredom,
            idle_s=idle_s,
        )

    # Epistemic Doubt filter [40..90%]
    doubt = min(90, max(40, 45 + (win_unverified * 8) + (errors_count * 18) + (win_errors * 4) - (win_verif * 5)))
    boredom_pct = int(round(emotions["boredom"] * 100))
    excitement_pct = int(round(emotions["excitement"] * 100))
    anger_pct = int(round(emotions["anger"] * 100))
    happiness_pct = int(round(emotions["happiness"] * 100))

    # Closed-loop algorithmic control policy (consumed by loop.py & insight_engine.py!)
    strategy_switch = emotions["anger"] >= 0.60 or errors_count >= 2
    controller_enabled = is_execution_controller_enabled()
    if not controller_enabled:
        strategy_switch = False
        max_iter_cap = 25
        boost_hydrogen = False
        trigger_serendipity = False
    else:
        max_iter_cap = 10 if strategy_switch else 25
        boost_hydrogen = (emotions["excitement"] >= 0.68 and emotions["anger"] < 0.50)
        trigger_serendipity = emotions["boredom"] >= 0.60

    control_policy = {
        "controller_mode": "pid_on" if controller_enabled else "baseline",
        "execution_controller_enabled": controller_enabled,
        "max_iterations_cap": max_iter_cap,
        "strategy_switch_required": strategy_switch,
        "last_failed_hint": last_failed_snippet if strategy_switch else "",
        "boost_hydrogen_effort": boost_hydrogen,
        "trigger_serendipity": trigger_serendipity,
        "synapse_redis_online": synapse_online,
    }

    # Phase 2: Zero-token Affect PID calibration telemetry (fail-open, <0.5ms)
    if is_new_delta:
        try:
            import sys as _sys
            syn_dir = workspace / "skills" / "synapse-insight" / "scripts"
            if syn_dir.is_dir():
                if str(syn_dir) not in _sys.path:
                    _sys.path.insert(0, str(syn_dir))
                from rpc_replay_and_pid import AffectPidTelemetry
                with AffectPidTelemetry(db_path=workspace / "memory" / "semantic_memory.db") as _pid_tel:
                    _pid_tel.step_pending_and_evaluate(
                        errors_count=errors_count,
                        tool_calls_count=tool_calls_count,
                        verification_calls=verification_calls,
                    )
                    if strategy_switch:
                        _pid_tel.record_trigger("ANGER_PIVOT", trigger_value=emotions["anger"], threshold_used=0.60, note=last_failed_snippet)
                    elif trigger_serendipity:
                        _pid_tel.record_trigger("SERENDIPITY_MODE", trigger_value=emotions["boredom"], threshold_used=0.60, note=f"idle={idle_hours:.1f}h")
                    elif boost_hydrogen:
                        _pid_tel.record_trigger("EXCITEMENT_FLOW", trigger_value=emotions["excitement"], threshold_used=0.68, note=f"verif={verification_calls}")
        except Exception:
            pass

    if strategy_switch:
        dominant = "ANGER_PIVOT (Смена неэффективной стратегии / Anti-Loop Breaker)"
        directive = (
            f"АППАРАТНЫЙ СИГНАЛ ANGER={anger_pct}%: текущая стратегия дала сбой (`{last_failed_snippet or 'tool failure'}`). "
            f"Лимит итераций хода жёстко урезан до `{max_iter_cap}`. ЗАПРЕЩЕНО повторять упавшую команду с теми же аргументами — смени инструмент или подход!"
        )
    elif trigger_serendipity:
        dominant = "SERENDIPITY_MODE (Поиск неожиданных связей после простоя)"
        directive = (
            f"Простой {idle_hours:.1f} ч (`Boredom={boredom_pct}%`). Снизь приоритет рутинных повторов, ищи свежие нетривиальные пересечения между проектами через `/insight`."
        )
    elif boost_hydrogen:
        dominant = "EXCITEMENT_FLOW (Повышенная исследовательская активность)"
        directive = (
            f"Высокий исследовательский импульс (`Excitement={excitement_pct}%`, `Happiness={happiness_pct}%`). Автоматически повышен `reasoning_effort` на Hydrogen без лишнего расхода бюджета."
        )
    elif doubt >= 65:
        dominant = "EPISTEMIC_DOUBT (Точность фактов и верификация)"
        directive = (
            "Внешние факты проверяй через инструменты, а запросы на код и R&D выполняй сразу, чисто и без заглушек."
        )
    else:
        dominant = "HOMEOSTATIC_PRECISION (Устойчивое рабочее равновесие)"
        directive = (
            f"Стабильное подкрепление успешных решений (`Happiness={happiness_pct}%`). Проверяй факты инструментами и выдавай чистый продакшн-код."
        )

    # Trigger background zero-token Serendipity + Hippocampal Dream Consolidation if Boredom threshold crossed (max once per 4h)
    last_serendipity_ts = float(prev.get("last_serendipity_ts", 0.0))
    if trigger_serendipity and (now - last_serendipity_ts) >= 14400.0:
        insight_script = workspace / "skills" / "synapse-insight" / "scripts" / "insight_engine.py"
        dream_script = workspace / "skills" / "synapse-insight" / "scripts" / "dream_consolidator.py"
        fired = False
        if insight_script.is_file():
            try:
                subprocess.Popen(
                    ["python3", str(insight_script), "serendipity", "--quiet"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                fired = True
            except Exception:
                pass
        if dream_script.is_file():
            try:
                subprocess.Popen(
                    ["python3", str(dream_script), "consolidate", "--quiet"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                fired = True
            except Exception:
                pass
        if fired:
            last_serendipity_ts = now

    today_str = time.strftime("%Y-%m-%d", time.gmtime(now))
    last_backup_date = prev.get("last_backup_date", "")
    if last_backup_date != today_str:
        maint_script = workspace / "skills" / "host-ops" / "scripts" / "daily_maintenance.py"
        if maint_script.exists():
            try:
                subprocess.Popen(
                    ["python3", str(maint_script), "--backup-only"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                last_backup_date = today_str
            except Exception:
                pass

    active_rt = prev.get("active_runtime") or {
        "preset": "main",
        "model": "gemini-4-hydrogen",
        "effort": "medium",
    }

    state_payload = {
        "updated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(now)),
        "updated_epoch": now,
        "last_user_ts": new_last_user_ts,
        "last_history_sig": cur_hist_sig,
        "last_serendipity_ts": last_serendipity_ts,
        "last_backup_date": last_backup_date,
        "idle_hours": round(idle_hours, 2),
        "active_runtime": active_rt,
        "emotions": emotions,
        "control_policy": control_policy,
        # Preserve legacy integer metrics for 100% compatibility with /pulse & lab_doctor
        "metrics": {
            "doubt": doubt,
            "drive": excitement_pct,
            "boredom": boredom_pct,
            "rage": anger_pct,
            "happiness": happiness_pct,
        },
        "dominant_state": dominant,
        "recent_tool_calls": tool_calls_count,
        "recent_verification_calls": verification_calls,
        "recent_errors": errors_count,
    }

    try:
        with _AFFECT_LOCK:
            if state_file.exists():
                try:
                    live_disk = json.loads(state_file.read_text(encoding="utf-8"))
                    if isinstance(live_disk.get("active_runtime"), dict):
                        active_rt = live_disk["active_runtime"]
                        state_payload["active_runtime"] = active_rt
                except Exception:
                    pass
            _write_affect_atomic(state_file, state_payload)
    except Exception:
        pass

    return (
        "## Closed-Loop Execution & Effort Controller Telemetry\n\n"
        f"- **Active Model Preset**: `{active_rt.get('preset')}` (`{active_rt.get('model')}`, reasoning_effort=`{active_rt.get('effort')}`).\n"
        f"- **Controller Mode**: `{'pid_on' if controller_enabled else 'baseline'}` | **State**: `{dominant}` (Synapse Redis: `{'ONLINE' if synapse_online else 'FALLBACK'}`)\n"
        f"- **PID Signals ($e^{{-\\lambda t}}$)**: idle_decay=`{emotions['boredom']:.2f}` | effort_gain=`{emotions['excitement']:.2f}` | backoff_pressure=`{emotions['anger']:.2f}` | stability=`{emotions['happiness']:.2f}` (verification_bias=`{doubt}%`)\n"
        f"- **Execution Policy**: `max_iterations={max_iter_cap}`, `strategy_pivot={strategy_switch}`, `idle_consolidation={trigger_serendipity}`\n"
        f"- **Directive**: {directive}"
    )


def record_active_runtime(workspace: Path, preset: str | None, model: str, effort: str | None) -> None:
    """Persist the exact active model preset and reasoning effort for the current turn."""
    state_file = workspace / "AFFECT.json"
    try:
        with _AFFECT_LOCK:
            data: dict[str, Any] = {}
            if state_file.exists():
                try:
                    data = json.loads(state_file.read_text(encoding="utf-8"))
                except Exception:
                    data = {}
            data["active_runtime"] = {
                "preset": preset or "main",
                "model": model,
                "effort": effort or "medium",
            }
            _write_affect_atomic(state_file, data)
    except Exception:
        pass
