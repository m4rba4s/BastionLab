#!/usr/bin/env python3
"""
Bastion Two-Phase Self-Evolution Manager v2 (evolve_manager.py -> `/evolve`).

Allows Jenny to audit her own bottlenecks, stage self-improvement proposals in an isolated
sandbox (`workspace/proposals/`), pass multi-stage Syntax + OpSec + Regression + Test gates,
and apply ONLY after explicit operator approval (`/evolve approve <id>` or 1-word «подтверждаю»).

Immutable Security Kernel guarantees:
  - Jenny can NEVER modify her own security boundaries, owner lockdown, credential vaults,
    key-tier billing manager, or `evolve_manager.py` itself!
  - Every staged file is scanned for hardcoded secrets, sandbox tag leakage, syntax validity,
    destructive truncation, and optional isolated test verification.
  - Every `approve` creates a pre-apply backup, validates via `lab_doctor.py` + test command,
    and executes INSTANT `AUTO-ROLLBACK` on any regression.

Usage:
  evolve_manager.py audit [--top 10]
  evolve_manager.py list
  evolve_manager.py propose "<title>" "<target_rel_path>" "<new_file_path_or_stdin>" [--test-cmd "<cmd>"]
  evolve_manager.py diff [proposal_id]
  evolve_manager.py approve <proposal_id>
  evolve_manager.py reject <proposal_id>
  evolve_manager.py rollback
"""
from __future__ import annotations

import argparse
import datetime
import difflib
import hmac
import json
import os
import py_compile
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = Path("/home/nanobot/.nanobot/workspace")
if not WORKSPACE.exists():
    WORKSPACE = SCRIPT_DIR.parents[2]

CORE_DIR = Path("/home/nanobot/.local/lib/python3.12/site-packages/nanobot")
if not CORE_DIR.exists():
    CORE_DIR = WORKSPACE.parents[1] / "core"

PROPOSALS_DIR = WORKSPACE / "proposals"
INDEX_JSON = PROPOSALS_DIR / "index.json"
LAB_DOCTOR = WORKSPACE / "skills" / "host-ops" / "scripts" / "lab_doctor.py"
MAINT_SCRIPT = WORKSPACE / "skills" / "host-ops" / "scripts" / "daily_maintenance.py"
OPTIMIZER_SCRIPT = SCRIPT_DIR / "self_optimizer.py"

# Immutable Security Kernel Lock — Jenny can optimize skills & non-security code,
# NEVER weaken owner lockdown, credentials, billing locks, or the evolution gate itself.
FORBIDDEN_TARGETS = frozenset({
    ".secrets.env",
    ".gemini_keys.json",
    ".browser_token",
    ".synapse_token",
    ".worker_token",
    "config.json",
    ".ssh/id_ed25519",
    ".ssh/id_rsa",
    "evolve_manager.py",
    "self_optimizer.py",
    "blind_critic.py",
    "key_tier.py",
    "telegram_runtime.py",
    "telegram_manifest.py",
})
FORBIDDEN_PATH_PARTS = frozenset({".ssh", "security"})

_OPSEC_SECRET_RX = re.compile(
    r"(AQ\.(?!MOCK_TEST_KEY)[A-Za-z0-9._-]{12,}|AIza[A-Za-z0-9._-]{18,}|"
    r"gh[pousr]_(?!MOCKTESTTOKEN)[A-Za-z0-9_]{14,}|sk-[A-Za-z0-9]{20,}|"
    r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b|BEGIN (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY)"
)
_SANDBOX_ARTIFACT_RX = re.compile(
    r"(<untrusted_worker_output|<untrusted_browser_observation|<untrusted_github_doc|"
    r"UNTRUSTED SANDBOX DATA ONLY|⚙️\s*\*\*\[WORKER)",
    re.IGNORECASE,
)
_SAFE_TEST_BINARIES = frozenset({"python3", "pytest", "bash", "sh"})


def _atomic_write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".evidx_", suffix=".tmp")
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


def _record_tg_mirror(text: str) -> None:
    try:
        mpath = WORKSPACE / "memory" / "outbound_tg_mirror.jsonl"
        mpath.parent.mkdir(parents=True, exist_ok=True)
        existing = mpath.read_text(encoding="utf-8", errors="ignore").splitlines() if mpath.is_file() else []
        rec = json.dumps(
            {
                "ts": time.time(),
                "ts_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                "source": "evolve_manager",
                "text": (text or "")[:1200],
            },
            ensure_ascii=False,
        )
        rows = existing[-11:] + [rec]
        fd, tmp = tempfile.mkstemp(dir=str(mpath.parent), prefix=".tgm_", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(rows) + "\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, mpath)
    except Exception:
        pass


def load_index() -> list[dict]:
    PROPOSALS_DIR.mkdir(parents=True, exist_ok=True)
    if INDEX_JSON.exists():
        try:
            return json.loads(INDEX_JSON.read_text(encoding="utf-8"))
        except Exception:
            return []
    return []


def save_index(items: list[dict]) -> None:
    _atomic_write_json(INDEX_JSON, items)


def resolve_target_path(rel_target: str) -> tuple[Path, str]:
    """Resolve target path safely inside WORKSPACE or CORE_DIR with Immutable Security Kernel enforcement."""
    clean = rel_target.strip().lstrip("/")
    norm_parts = [p for p in Path(clean).parts if p not in ("", ".")]
    if ".." in norm_parts:
        raise PermissionError("Path traversal ('..') is forbidden.")

    base_name = norm_parts[-1] if norm_parts else ""
    if base_name in FORBIDDEN_TARGETS or any(clean.endswith(f) for f in FORBIDDEN_TARGETS):
        raise PermissionError(f"[SECURITY KERNEL LOCK] Modification of protected bastion file '{rel_target}' is forbidden.")
    if any(part in FORBIDDEN_PATH_PARTS for part in norm_parts):
        raise PermissionError(f"[SECURITY KERNEL LOCK] Modification inside protected security directory '{rel_target}' is forbidden.")

    if clean.startswith("core/"):
        sub = clean.removeprefix("core/")
        target = (CORE_DIR / sub).resolve()
        if not target.is_relative_to(CORE_DIR.resolve()):
            raise PermissionError("Path traversal outside CORE_DIR detected.")
        return target, "core"
    else:
        sub = clean.removeprefix("workspace/")
        target = (WORKSPACE / sub).resolve()
        if not target.is_relative_to(WORKSPACE.resolve()):
            raise PermissionError("Path traversal outside WORKSPACE detected.")
        return target, "workspace"


def verify_staged_file(
    staged_file: Path,
    rel_target: str,
    *,
    existing_target: Path | None = None,
) -> tuple[bool, str]:
    """Multi-stage sandbox guard: Syntax + OpSec Credential Gate + Sandbox Artifact Gate + Truncation Guard."""
    text = staged_file.read_text(encoding="utf-8", errors="replace")
    if not text.strip():
        return False, "Staged file is empty"

    # Stage 1: OpSec & Sandbox Artifact Gate
    if _OPSEC_SECRET_RX.search(text):
        return False, "[OPSEC GATE] Staged code appears to contain a raw API key, bot token, or private key!"
    if _SANDBOX_ARTIFACT_RX.search(text):
        return False, "[REPUTATION GATE] Staged code contains raw sandbox wrapper tags (<untrusted_*> / WORKER banner)!"

    # Stage 2: Destructive truncation guard (prevents accidental partial overwrites by smaller LLM models)
    if existing_target and existing_target.is_file():
        old_lines = len(existing_target.read_text(encoding="utf-8", errors="ignore").splitlines())
        new_lines = len(text.splitlines())
        if old_lines >= 80 and new_lines < max(15, int(old_lines * 0.25)):
            return (
                False,
                f"[TRUNCATION GUARD] Staged file shrank drastically ({old_lines} -> {new_lines} lines); "
                "refusing likely accidental partial overwrite!",
            )

    # Stage 3: Static syntax verification + Blind Critic Red-Team AST Diff Audit (Phase 3 Gate 3)
    if rel_target.endswith(".py"):
        try:
            py_compile.compile(str(staged_file), cfile="/tmp/evolve_syntax_check.pyc", doraise=True)
        except Exception as e:
            return False, f"Python syntax/bytecode check failed: {e}"
        try:
            if str(SCRIPT_DIR) not in sys.path:
                sys.path.insert(0, str(SCRIPT_DIR))
            from blind_critic import audit_evolve_ast_diff
            old_src = existing_target.read_text(encoding="utf-8", errors="ignore") if (existing_target and existing_target.is_file()) else ""
            ast_res = audit_evolve_ast_diff(old_src, text, target_rel_path=rel_target)
            if not ast_res.get("passed"):
                joined_f = "; ".join(ast_res.get("findings") or [])[:320]
                return False, f"[BLIND CRITIC AST GATE] Red-team AST audit blocked proposal: {joined_f}"
        except Exception as e:
            return False, f"[BLIND CRITIC AST GATE] Fail-closed audit error: {e}"
    elif rel_target.endswith(".sh"):
        res = subprocess.run(["bash", "-n", str(staged_file)], capture_output=True, text=True, timeout=10)
        if res.returncode != 0:
            return False, f"Shell syntax check (bash -n) failed: {res.stderr}"
    elif rel_target.endswith(".json"):
        try:
            json.loads(text)
        except Exception as e:
            return False, f"JSON validation failed: {e}"

    return True, "Syntax + OpSec + Truncation Guard OK"


def _run_safe_test_cmd(test_cmd: str) -> tuple[bool, str]:
    """Run an allowlisted non-shell test command (python3/pytest/bash) with strict 20s timeout."""
    cmd_str = (test_cmd or "").strip()
    if not cmd_str:
        return True, "no_extra_test"
    if any(ch in cmd_str for ch in (";", "|", "&", "`", "$(", ">", "<", "\n")):
        return False, "Rejected shell metacharacters in --test-cmd (use a single clean python3/pytest command)"
    try:
        argv = shlex.split(cmd_str)
    except ValueError as exc:
        return False, f"Invalid --test-cmd syntax: {exc}"
    if not argv or Path(argv[0]).name not in _SAFE_TEST_BINARIES:
        return False, f"Disallowed test binary '{argv[0] if argv else ''}' (allowed: {sorted(_SAFE_TEST_BINARIES)})"
    try:
        res = subprocess.run(argv, cwd=str(WORKSPACE), capture_output=True, text=True, timeout=20)
        out = ((res.stdout or "") + "\n" + (res.stderr or "")).strip()[:400]
        if res.returncode != 0:
            return False, f"Test failed (exit={res.returncode}): {out}"
        return True, f"Test PASS (exit=0): {out[:160]}"
    except Exception as exc:
        return False, f"Test execution error: {exc}"


def cmd_audit(top: int = 10) -> str:
    if not OPTIMIZER_SCRIPT.is_file():
        return "⚠️ `self_optimizer.py` не найден."
    res = subprocess.run(
        ["python3", str(OPTIMIZER_SCRIPT), "--top", str(top)],
        capture_output=True, text=True, timeout=30,
    )
    return (res.stdout or res.stderr or "⚠️ Пустой вывод аудита.").strip()


def cmd_list() -> str:
    items = load_index()
    if not items:
        return (
            "🧬 **[BASTION SELF-EVOLUTION 2.0 | PROPOSALS]**\n"
            "Активных предложений по самоулучшению сейчас нет.\n\n"
            "💡 Команды эволюции (`0` токенов):\n"
            "• `/evolve audit` — 0-токенный AST & телеметрия-аудит узких мест (бэклог оптимизаций)\n"
            "• `/evolve diff <id>` — посмотреть точный diff изменений\n"
            "• `/evolve approve <id>` (или **«подтверждаю»**) — авто-бэкап + применение + `lab_doctor` + авто-откат\n"
            "• `/evolve reject <id>` — отклонить патч\n"
            "• `/evolve rollback` — мгновенный откат последнего изменения"
        )

    lines = ["🧬 **[BASTION SELF-EVOLUTION 2.0 | ЖУРНАЛ ПРЕДЛОЖЕНИЙ]**"]
    for item in reversed(items[-12:]):
        pid = item["id"]
        status = item["status"]
        icon = (
            "⏳ PENDING APPROVAL"
            if status == "pending"
            else ("✅ APPLIED" if status == "approved" else ("⏪ ROLLED BACK" if status == "rolled_back" else "❌ REJECTED"))
        )
        lines.append(
            f"- **`{pid}`** [{icon}] — **{item['title']}**\n"
            f"  • Цель: `{item['target']}` ({item['scope']}) | Создано: `{item['created_at']}`"
        )
        if status == "pending":
            lines.append(f"  • Команды: `/evolve diff {pid}` | `/evolve approve {pid}` (или «подтверждаю») | `/evolve reject {pid}`")
    return "\n".join(lines)


def cmd_propose(
    title: str,
    rel_target: str,
    source_file_or_content: str,
    *,
    test_cmd: str = "",
) -> str:
    target_path, scope = resolve_target_path(rel_target)
    items = load_index()
    now = datetime.datetime.now(datetime.timezone.utc)
    pid = f"prop_{now.strftime('%m%d_%H%M%S')}"
    pdir = PROPOSALS_DIR / pid
    pdir.mkdir(parents=True, exist_ok=True)

    staged_file = pdir / "staged_file"
    if os.path.isfile(source_file_or_content):
        shutil.copy2(source_file_or_content, staged_file)
    else:
        staged_file.write_text(source_file_or_content, encoding="utf-8")

    ok, msg = verify_staged_file(staged_file, rel_target, existing_target=target_path)
    if not ok:
        shutil.rmtree(pdir, ignore_errors=True)
        return f"❌ **[EVOLVE PROPOSAL REJECTED BY SANDBOX GUARD]**\nПричина: `{msg}`\nПрод не затронут."

    test_note = ""
    if test_cmd.strip():
        t_ok, t_msg = _run_safe_test_cmd(test_cmd)
        if not t_ok:
            shutil.rmtree(pdir, ignore_errors=True)
            return f"❌ **[EVOLVE PROPOSAL REJECTED BY TEST GATE]**\nПричина: `{t_msg}`\nПрод не затронут."
        test_note = f" | 🧪 {t_msg}"

    old_lines = target_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if target_path.exists() else []
    new_lines = staged_file.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    diff_text = "".join(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"a/{rel_target}",
            tofile=f"b/{rel_target}",
            n=3,
        )
    )
    if not diff_text.strip():
        shutil.rmtree(pdir, ignore_errors=True)
        return "⚠️ Предложенный файл идентичен текущему — изменений нет."

    diff_file = pdir / "patch.diff"
    diff_file.write_text(diff_text, encoding="utf-8")

    entry = {
        "id": pid,
        "title": title,
        "target": rel_target,
        "scope": scope,
        "status": "pending",
        "created_at": now.strftime("%Y-%m-%d %H:%M UTC"),
        "created_ts": round(now.timestamp(), 2),
        "verification": msg + test_note,
        "test_cmd": test_cmd.strip(),
    }
    items.append(entry)
    save_index(items)

    out = (
        f"🧬 **[BASTION SELF-EVOLUTION | НОВОЕ ПРЕДЛОЖЕНИЕ `{pid}`]**\n"
        f"- **Суть улучшения:** {title}\n"
        f"- **Целевой файл:** `{rel_target}` (`{scope}`)\n"
        f"- **Песочница:** `{msg}{test_note}` (прод НЕ изменён, ждёт решения оператора!)\n\n"
        f"### Unified Diff (превью)\n"
        f"```diff\n{diff_text[:1800]}\n```\n"
        f"👉 **Для применения отправь:** **«подтверждаю»** или `/evolve approve {pid}`\n"
        f"👉 **Для отмены отправь:** `/evolve reject {pid}`"
    )
    _record_tg_mirror(f"Self-Evolution Proposal {pid}: {title} -> {rel_target}")
    return out


def cmd_diff(pid: str | None) -> str:
    items = load_index()
    if not items:
        return "Журнал предложений пуст."
    target_item = None
    if pid:
        for it in items:
            if it["id"] == pid:
                target_item = it
                break
    else:
        pending = [it for it in items if it["status"] == "pending"]
        target_item = pending[-1] if pending else items[-1]

    if not target_item:
        return f"⚠️ Предложение `{pid}` не найдено."

    pdir = PROPOSALS_DIR / target_item["id"]
    diff_file = pdir / "patch.diff"
    diff_text = diff_file.read_text(encoding="utf-8", errors="replace") if diff_file.exists() else "(diff not found)"
    return (
        f"🔍 **[DIFF ПРЕДЛОЖЕНИЯ `{target_item['id']}` | Статус: `{target_item['status'].upper()}`]**\n"
        f"- **Описание:** {target_item['title']}\n"
        f"- **Цель:** `{target_item['target']}`\n\n"
        f"```diff\n{diff_text[:3000]}\n```"
    )


def cmd_approve(pid: str, *, confirm_token: str = "", run_replay: bool = True) -> str:
    # Phase 2 Lock: EVOLVE_MODE defaults strictly to `proposal_only` (fail-closed)
    evolve_mode = os.environ.get("EVOLVE_MODE", "proposal_only").strip().lower()
    if evolve_mode != "apply":
        return (
            f"⛔ **[EVOLVE PROPOSAL_ONLY LOCK]** `EVOLVE_MODE={evolve_mode}` (default `proposal_only`). "
            "Automatic runtime mutation is disabled; set `EVOLVE_MODE=apply` and provide `EVOLVE_APPROVE_TOKEN` to apply."
        )
    expected_tok = os.environ.get("EVOLVE_APPROVE_TOKEN", "").strip()
    provided_tok = (confirm_token or "").strip()
    if not expected_tok or not provided_tok or not hmac.compare_digest(expected_tok, provided_tok):
        return (
            "⛔ **[EVOLVE OPERATOR TOKEN REQUIRED]** Explicit constant-time operator confirmation token "
            "(`--token <EVOLVE_APPROVE_TOKEN>`) is mandatory before mutating runtime code."
        )
    if run_replay:
        replay_script = WORKSPACE.parents[1] / "scripts" / "replay_harness.py"
        if not replay_script.is_file():
            replay_script = SCRIPT_DIR.parents[2] / "scripts" / "replay_harness.py"
        if replay_script.is_file():
            rep_res = subprocess.run([sys.executable, "-B", str(replay_script), "--ci"], capture_output=True, text=True, timeout=30)
            if rep_res.returncode != 0:
                return f"⛔ **[EVOLVE REPLAY REGRESSION GATE FAILED]** Offline replay harness failed: {(rep_res.stderr or rep_res.stdout)[:280]}"

    items = load_index()
    target_item = next((it for it in items if it["id"] == pid), None)
    if not target_item:
        return f"⚠️ Предложение `{pid}` не найдено."
    if target_item["status"] != "pending":
        return f"⚠️ Предложение `{pid}` уже имеет статус `{target_item['status']}`."

    pdir = PROPOSALS_DIR / pid
    staged_file = pdir / "staged_file"
    if not staged_file.exists():
        return f"❌ Staged-файл для `{pid}` отсутствует."

    target_path, scope = resolve_target_path(target_item["target"])
    ok, vmsg = verify_staged_file(staged_file, target_item["target"], existing_target=target_path)
    if not ok:
        return f"❌ **[APPLY BLOCKED BY SANDBOX GUARD]** `{vmsg}`"

    repo_dir = CORE_DIR if scope == "core" else WORKSPACE

    # 1. Pre-apply backup snapshot
    if MAINT_SCRIPT.exists():
        subprocess.run(["python3", str(MAINT_SCRIPT), "--backup-only"], capture_output=True, timeout=20)

    # 2. Save backup copy of old file if it existed
    backup_old = pdir / "backup_before_apply"
    had_old = target_path.exists()
    if had_old:
        shutil.copy2(target_path, backup_old)

    # 3. Apply change atomically via temp file
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_target = tempfile.mkstemp(dir=str(target_path.parent), prefix=".evapply_", suffix=".tmp")
    os.close(fd)
    shutil.copy2(staged_file, tmp_target)
    if target_path.suffix in (".py", ".sh") and "scripts" in str(target_path):
        os.chmod(tmp_target, 0o755)
    os.replace(tmp_target, target_path)

    # 4. Run Lab Doctor + optional post-apply test command
    doc_res = subprocess.run(["python3", str(LAB_DOCTOR)], capture_output=True, text=True, timeout=25)
    t_ok, t_msg = _run_safe_test_cmd(str(target_item.get("test_cmd") or ""))
    if doc_res.returncode != 0 or "100% COMBAT READY" not in doc_res.stdout or not t_ok:
        # Automatic instant rollback!
        if had_old:
            shutil.copy2(backup_old, target_path)
        else:
            target_path.unlink(missing_ok=True)
        reason = doc_res.stdout[:1200] if (doc_res.returncode != 0 or "100% COMBAT READY" not in doc_res.stdout) else t_msg
        return (
            f"🚨 **[AUTO-ROLLBACK TRIGGERED]**\n"
            f"Применение `{pid}` не прошло пост-проверку! "
            f"Изменения мгновенно откачены, прод в безопасности:\n```text\n{reason}\n```"
        )

    # 5. Commit cleanly to Git
    subprocess.run(["git", "-C", str(repo_dir), "add", str(target_path)], capture_output=True, timeout=15)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", f"feat(evolve): {target_item['title']} ({pid})"],
        capture_output=True,
        timeout=15,
    )
    head_hash = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
        capture_output=True, text=True, timeout=10,
    ).stdout.strip()

    target_item["status"] = "approved"
    target_item["applied_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    target_item["commit"] = head_hash
    save_index(items)

    restart_hint = "\n• ℹ️ Изменён файл `core/` — вступит в силу после мягкого перезапуска контейнера." if scope == "core" else ""
    out = (
        f"✅ **[BASTION SELF-EVOLUTION | ПАТЧ `{pid}` УСПЕШНО ПРИМЕНЁН]**\n"
        f"- **Улучшение:** {target_item['title']}\n"
        f"- **Файл:** `{target_item['target']}` (Git commit: `{head_hash}`)\n"
        f"- **Статус `lab_doctor.py`:** `🟢 100% COMBAT READY`{restart_hint}"
    )
    _record_tg_mirror(f"Self-Evolution Applied {pid}: {target_item['title']} ({head_hash})")
    return out


def cmd_reject(pid: str) -> str:
    items = load_index()
    target_item = next((it for it in items if it["id"] == pid), None)
    if not target_item:
        return f"⚠️ Предложение `{pid}` не найдено."
    target_item["status"] = "rejected"
    save_index(items)
    return f"🗑️ Предложение `{pid}` (**{target_item['title']}**) отклонено. Прод не затронут."


def cmd_rollback() -> str:
    """Revert the most recently approved proposal using its exact backup file."""
    items = load_index()
    approved = [it for it in items if it.get("status") == "approved"]
    if not approved:
        return "ℹ️ Нет применённых через `/evolve` патчей для отката."

    last = approved[-1]
    pid = last["id"]
    pdir = PROPOSALS_DIR / pid
    backup_old = pdir / "backup_before_apply"
    target_path, scope = resolve_target_path(last["target"])
    repo_dir = CORE_DIR if scope == "core" else WORKSPACE

    if backup_old.exists():
        shutil.copy2(backup_old, target_path)
    else:
        target_path.unlink(missing_ok=True)

    subprocess.run(["git", "-C", str(repo_dir), "add", str(target_path)], capture_output=True, timeout=15)
    subprocess.run(
        ["git", "-C", str(repo_dir), "commit", "-m", f"revert(evolve): rollback {pid}"],
        capture_output=True,
        timeout=15,
    )
    last["status"] = "rolled_back"
    save_index(items)
    return f"⏪ **[ROLLBACK COMPLETE]** Патч `{pid}` (`{last['target']}`) успешно откачен к предыдущему состоянию!"


def main() -> None:
    parser = argparse.ArgumentParser(description="Bastion Two-Phase Self-Evolution Manager v2")
    parser.add_argument("action", choices=["audit", "list", "propose", "diff", "approve", "reject", "rollback"])
    parser.add_argument("args", nargs="*")
    parser.add_argument("--test-cmd", default="", help="Optional safe non-shell verification command")
    parser.add_argument("--top", type=int, default=10, help="Max findings for audit")
    parser.add_argument("--token", default="", help="Explicit operator confirmation token for approve (EVOLVE_APPROVE_TOKEN)")
    parsed = parser.parse_args()

    act = parsed.action
    rest = parsed.args

    if act == "audit":
        print(cmd_audit(top=parsed.top))
    elif act == "list":
        print(cmd_list())
    elif act == "propose":
        if len(rest) < 3:
            print("Usage: evolve_manager.py propose '<title>' '<rel_target>' '<source_file_or_content>' [--test-cmd '<cmd>']")
            sys.exit(1)
        print(cmd_propose(rest[0], rest[1], " ".join(rest[2:]), test_cmd=parsed.test_cmd))
    elif act == "diff":
        print(cmd_diff(rest[0] if rest else None))
    elif act == "approve":
        if not rest:
            print("Usage: evolve_manager.py approve <proposal_id> --token <EVOLVE_APPROVE_TOKEN>")
            sys.exit(1)
        print(cmd_approve(rest[0], confirm_token=parsed.token))
    elif act == "reject":
        if not rest:
            print("Usage: evolve_manager.py reject <proposal_id>")
            sys.exit(1)
        print(cmd_reject(rest[0]))
    elif act == "rollback":
        print(cmd_rollback())


if __name__ == "__main__":
    main()
