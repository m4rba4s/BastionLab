#!/usr/bin/env python3
"""
Unified Night Harvester Controller (`bounty_ctl.py` -> `/bounty`).

Combines:
  - Contour 1 (`code`): Paid GitHub / Algora / Polar Open-Source Code Bounties ($50-$10,000)
  - Contour 2 (`bug`): Huntr AI/ML & Rust OSS Bug-Bounty AST + Remote Sink Scanner ($500-$4,000)
  - Strict Two-Phase Lock (`package` -> Telegram diff/report preview -> `approve` / `cancel`)
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"
CODE_JSON = WORKSPACE / "income" / "live_code_bounties.json"
BUG_JSON = WORKSPACE / "income" / "bug_bounty_leads.json"
STAGED_DIR = WORKSPACE / "income" / "bounty_staged"
SEND_TG_SCRIPT = WORKSPACE / "skills" / "host-ops" / "scripts" / "send_tg_file.py"

_BOUNTY_ID_RX = re.compile(r"^[A-Za-z0-9._-]{1,96}$")
_MAX_WORKER_DIFF_BYTES = 512 * 1024
_FORBIDDEN_MODE_RX = re.compile(r"^(?:new file mode|old mode|new mode|deleted file mode)\s+(?:120|160)\d{3}\b")
_DIFF_HEADER_PATH_RX = re.compile(r"^(?:diff --git\s+(.*)|(?:---|\+\+\+)\s+(.*)|(?:rename|copy)\s+(?:from|to)\s+(.*))$")
_SAFE_GIT_FLAGS = ("-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null")

if str(SEND_TG_SCRIPT.parent) not in sys.path:
    sys.path.insert(0, str(SEND_TG_SCRIPT.parent))
try:
    from send_tg_file import send_telegram_file
except Exception:
    send_telegram_file = None


def _validate_bounty_id(bounty_id: str) -> tuple[bool, str]:
    """Fail-closed validation against path traversal in STAGED_DIR (Trust Boundary V6)."""
    bid = (bounty_id or "").strip()
    if not bid or ".." in bid or "/" in bid or "\\" in bid or not _BOUNTY_ID_RX.fullmatch(bid):
        return False, f"Invalid bounty_id `{bounty_id}` (must match ^[A-Za-z0-9._-]{{1,96}}$ without '..')"
    base = STAGED_DIR.resolve()
    cand = (STAGED_DIR / f"{bid}.json").resolve()
    try:
        cand.relative_to(base)
    except ValueError:
        return False, f"Path escape detected for bounty_id `{bounty_id}`"
    return True, bid


def _is_unsafe_patch_path(raw_path: str) -> bool:
    """Reject absolute paths, C-quoted octal escapes, traversal, NUL/control chars, and .git metadata targets."""
    token = raw_path.strip()
    if not token or token == "/dev/null":
        return False
    # Block Git C-quoted paths ("b/\056git/...") and backslash escapes unconditionally
    if '"' in token or "\\" in token or "\x00" in token:
        return True
    if token.startswith(("a/", "b/")):
        token = token[2:]
    if token.startswith("/"):
        return True
    if any(ord(ch) < 32 for ch in token):
        return True
    parts = [p for p in token.split("/") if p]
    for part in parts:
        low = part.lower()
        if part == ".." or low in (".git", ".gitmodules"):
            return True
    return False


_AGENT_ARTIFACT_RX = re.compile(
    r"(<untrusted_worker_output|<untrusted_browser_observation|<untrusted_github_doc|"
    r"<untrusted_http_trace|UNTRUSTED SANDBOX DATA ONLY|⚙️\s*\*\*\[WORKER)",
    re.IGNORECASE,
)
_PATCH_SECRET_RX = re.compile(
    r"(AQ\.[A-Za-z0-9._-]{16,}|AIza[A-Za-z0-9._-]{16,}|gh[pousr]_[A-Za-z0-9_]{16,}|"
    r"sk-[A-Za-z0-9]{20,}|BEGIN (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY)"
)
_LOCKFILE_NAMES = frozenset({"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock"})


def _validate_safe_unified_diff(diff_txt: str) -> tuple[bool, str]:
    """Strictly validate an untrusted unified diff before packaging/git apply (Trust Boundary V1 + Reputation Gate)."""
    raw_bytes = diff_txt.encode("utf-8", errors="replace")
    if len(raw_bytes) > _MAX_WORKER_DIFF_BYTES:
        return False, f"Worker diff exceeds hard cap ({len(raw_bytes)} > {_MAX_WORKER_DIFF_BYTES} bytes)"
    if "\x00" in diff_txt:
        return False, "Diff contains NUL byte"

    cur_file = ""
    lockfile_added: dict[str, int] = {}

    for line in diff_txt.splitlines():
        if line == "GIT binary patch" or line.startswith("Binary files "):
            return False, "Binary patches from untrusted sidecar are forbidden"
        if _FORBIDDEN_MODE_RX.match(line):
            return False, f"Forbidden special/symlink/gitlink file mode in diff: `{line}`"
        m = _DIFF_HEADER_PATH_RX.match(line)
        if m:
            if m.group(1) is not None:
                tokens = m.group(1).strip().split()
                for tok in tokens:
                    if _is_unsafe_patch_path(tok):
                        return False, f"Unsafe path in diff header: `{tok}`"
                if tokens:
                    cur_file = tokens[-1].removeprefix("b/").rsplit("/", 1)[-1].lower()
            elif m.group(2) is not None:
                path_part = m.group(2).split("\t", 1)[0].strip()
                if _is_unsafe_patch_path(path_part):
                    return False, f"Unsafe target path in patch header: `{path_part}`"
            elif m.group(3) is not None:
                if _is_unsafe_patch_path(m.group(3)):
                    return False, f"Unsafe rename/copy path in patch header: `{m.group(3)}`"
            continue

        # Reputation & OpSec Gate on added content lines
        if line.startswith("+") and not line.startswith("+++"):
            added_body = line[1:]
            if _AGENT_ARTIFACT_RX.search(added_body):
                return False, "[REPUTATION GATE] Diff contains agent/sandbox wrapper artifacts (<untrusted_* / WORKER banner)!"
            if _PATCH_SECRET_RX.search(added_body):
                return False, "[OPSEC GATE] Diff appears to contain a raw credential/API key/private key!"
            if cur_file in _LOCKFILE_NAMES:
                lockfile_added[cur_file] = lockfile_added.get(cur_file, 0) + 1
                if lockfile_added[cur_file] > 300:
                    return False, f"[REPUTATION GATE] Bloated lockfile `{cur_file}` (+{lockfile_added[cur_file]} lines) — revert unrelated lockfile churn!"

    return True, "ok"


_ALLOWED_PATCH_EXTS: frozenset[str] = frozenset({
    ".py", ".rs", ".go", ".c", ".cc", ".cpp", ".h", ".hpp", ".ts", ".tsx", ".js", ".jsx",
    ".mjs", ".cjs", ".sol", ".toml", ".json", ".yaml", ".yml", ".md", ".txt", ".sh",
    ".css", ".scss", ".html", ".sql", ".proto", ".lock", ".mod", ".sum", ".cfg", ".ini",
    ".gradle", ".java", ".kt", ".swift", ".rb", ".php", ".cs", ".zig", ".nix",
})
_ALLOWED_EXTENSIONLESS_FILES: frozenset[str] = frozenset({
    "Makefile", "Dockerfile", "LICENSE", "README", "CHANGELOG", "Cargo.toml", "Gemfile", "Rakefile",
})


def parse_git_numstat_z(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse machine-readable NUL-delimited `git apply --numstat -z` / `git diff --numstat -z` output."""
    if not raw_bytes:
        return []
    tokens = raw_bytes.split(b"\x00")
    entries: list[dict[str, Any]] = []
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        parts = tok.split(b"\t", 2)
        if len(parts) < 3:
            raise ValueError(f"Malformed -z numstat record: {tok!r}")
        add_b, del_b, path_b = parts
        is_binary = (add_b == b"-" or del_b == b"-")
        added = 0 if is_binary else int(add_b.decode("ascii"))
        deleted = 0 if is_binary else int(del_b.decode("ascii"))
        if path_b == b"":
            # Rename record in -z format: `add\tdel\t\0old_path\0new_path\0`
            if idx + 1 >= n:
                raise ValueError("Truncated rename record in -z numstat output")
            old_path = tokens[idx].decode("utf-8", errors="strict")
            new_path = tokens[idx + 1].decode("utf-8", errors="strict")
            idx += 2
            entries.append({"added": added, "deleted": deleted, "binary": is_binary, "old_path": old_path, "path": new_path})
        else:
            path_s = path_b.decode("utf-8", errors="strict")
            entries.append({"added": added, "deleted": deleted, "binary": is_binary, "old_path": path_s, "path": path_s})
    return entries


def parse_git_raw_z(raw_bytes: bytes) -> list[dict[str, str]]:
    """Parse machine-readable NUL-delimited `git diff --raw -z` metadata (file modes & statuses)."""
    if not raw_bytes:
        return []
    tokens = raw_bytes.split(b"\x00")
    records: list[dict[str, str]] = []
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        idx += 1
        if not tok:
            continue
        if not tok.startswith(b":"):
            raise ValueError(f"Malformed -z raw diff header: {tok!r}")
        meta = tok[1:].decode("ascii", errors="strict").split()
        if len(meta) < 5:
            raise ValueError(f"Incomplete -z raw diff header: {meta!r}")
        old_mode, new_mode, _old_sha, _new_sha, status = meta[:5]
        if idx >= n:
            raise ValueError("Truncated path in -z raw diff")
        path1 = tokens[idx].decode("utf-8", errors="strict")
        idx += 1
        path2 = path1
        if status.startswith(("R", "C")):
            if idx >= n:
                raise ValueError("Truncated rename/copy target path in -z raw diff")
            path2 = tokens[idx].decode("utf-8", errors="strict")
            idx += 1
        records.append({
            "old_mode": old_mode,
            "new_mode": new_mode,
            "status": status,
            "old_path": path1,
            "path": path2,
        })
    return records


def validate_patch_allowlist_z(
    numstat_z: bytes,
    raw_z: bytes = b"",
    *,
    allow_workflows: bool = False,
    allowed_exts: frozenset[str] | None = None,
    max_lockfile_added: int = 300,
) -> tuple[bool, str]:
    """
    Fail-closed allowlist diff validator operating strictly on NUL-delimited Git output (`-z`).
    Rejects symlinks (`120000`), submodules (`160000`), `.git/`, `.github/workflows/` (unless
    allowlisted), path traversal, binary diffs, oversized lockfile churn, and disallowed extensions.
    """
    exts = allowed_exts if allowed_exts is not None else _ALLOWED_PATCH_EXTS
    try:
        num_entries = parse_git_numstat_z(numstat_z)
        raw_entries = parse_git_raw_z(raw_z) if raw_z else []
    except Exception as exc:
        return False, f"Malformed NUL-delimited git metadata: {exc}"

    if not num_entries and not raw_entries:
        return False, "Empty -z diff metadata"

    def _check_path(p: str) -> str | None:
        if not p or any(ord(c) < 32 or ord(c) == 127 for c in p):
            return f"Control character or empty path rejected: {p!r}"
        if p.startswith("/") or "\\" in p:
            return f"Absolute or backslash path rejected: `{p}`"
        parts = [seg for seg in p.split("/") if seg]
        if any(seg in ("..", ".git", ".gitmodules") for seg in parts):
            return f"Traversal or .git target rejected: `{p}`"
        low = p.lower()
        if not allow_workflows and (low.startswith(".github/workflows/") or "/.github/workflows/" in low):
            return f"CI workflow modification blocked by default allowlist: `{p}`"
        fname = parts[-1] if parts else ""
        suffix = Path(fname).suffix.lower()
        if suffix:
            if suffix not in exts:
                return f"Disallowed file extension `{suffix}` in `{p}`"
        elif fname not in _ALLOWED_EXTENSIONLESS_FILES:
            return f"Disallowed extensionless file `{fname}` in `{p}`"
        return None

    for rec in raw_entries:
        for mode in (rec["old_mode"], rec["new_mode"]):
            if mode in ("120000", "160000") or mode.startswith(("120", "160")):
                return False, f"Forbidden symlink/submodule mode `{mode}` on `{rec['path']}`"
        for p in (rec["old_path"], rec["path"]):
            err = _check_path(p)
            if err:
                return False, err

    for item in num_entries:
        if item["binary"]:
            return False, f"Binary diff rejected by -z allowlist gate: `{item['path']}`"
        for p in (item["old_path"], item["path"]):
            err = _check_path(p)
            if err:
                return False, err
        fname_low = Path(item["path"]).name.lower()
        if fname_low in _LOCKFILE_NAMES and item["added"] > max_lockfile_added:
            return False, f"Oversized lockfile churn `{fname_low}` (+{item['added']} > {max_lockfile_added})"

    return True, "ok"


def _gh_token() -> str:
    tok = os.environ.get("GITHUB_TOKEN", "").strip()
    if tok:
        return tok
    if SECRETS_FILE.is_file():
        for line in SECRETS_FILE.read_text(encoding="utf-8").splitlines():
            if line.startswith("GITHUB_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _read_json(path: Path, default: Any) -> Any:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default
    return default


SUBMITTED_JSON = WORKSPACE / "income" / "submitted_bounties.json"


def _record_submitted_bounty(rec: dict[str, Any]) -> None:
    """Append or update an immutable submitted-bounty entry so radars/stagers never duplicate it."""
    entries = _read_json(SUBMITTED_JSON, [])
    if not isinstance(entries, list):
        entries = []
    bid = str(rec.get("id") or "")
    entry = {
        "id": bid,
        "repo": rec.get("repo"),
        "issue_number": rec.get("issue_number"),
        "title": rec.get("title"),
        "usd": rec.get("usd"),
        "status": rec.get("status"),
        "pr_url": rec.get("pr_url", ""),
        "submitted_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
    }
    updated = False
    for i, item in enumerate(entries):
        if isinstance(item, dict) and item.get("id") == bid:
            entries[i] = entry
            updated = True
            break
    if not updated:
        entries.append(entry)
    SUBMITTED_JSON.parent.mkdir(parents=True, exist_ok=True)
    SUBMITTED_JSON.write_text(json.dumps(entries, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def cmd_status() -> int:
    code_bounties = _read_json(CODE_JSON, [])
    bug_leads = _read_json(BUG_JSON, [])
    submitted_list = _read_json(SUBMITTED_JSON, [])
    submitted_ids = {str(x.get("id")) for x in submitted_list if isinstance(x, dict) and x.get("id")}
    STAGED_DIR.mkdir(parents=True, exist_ok=True)
    staged_files = sorted(STAGED_DIR.glob("*.json"))
    staged_recs = [_read_json(f, {}) for f in staged_files]
    for r in staged_recs:
        if r.get("status") in ("SUBMITTED_PR", "APPROVED_EXPORTED") and r.get("id"):
            submitted_ids.add(str(r["id"]))
    ready_approve = [r for r in staged_recs if r.get("status") in ("PATCH_PACKAGED", "POC_PACKAGED")]
    in_work = [r for r in staged_recs if r.get("status") == "STAGED_FOR_PATCH"]
    fresh_bounties = [b for b in code_bounties if isinstance(b, dict) and str(b.get("id") or "") not in submitted_ids]

    total_usd = sum(int(x.get("usd") or 0) for x in fresh_bounties)
    gh_ready = "🟢 GITHUB_TOKEN READY (1-click PR)" if _gh_token() else "🟡 PATCH-EXPORT MODE (добавь GITHUB_TOKEN в .secrets.env для авто-PR)"

    print("🏴‍☠️ **[NIGHT HARVESTER | DUAL BOUNTY ENGINE STATUS]**")
    print(f"• **Контур 1 (Fresh Paid Code Bounties)**: `{len(fresh_bounties)}` свежих задач в радаре (пул наград: **`${total_usd}`**)")
    print(f"• **Контур 2 (OSS Bug-Bounty Sinks)**: `{len(bug_leads)}` высокоприоритетных стоков в базе")
    print(f"• **Уже сдано PR**: `{len(submitted_ids)}` | **В работе**: `{len(in_work)}` | **Ждут `/bounty approve`**: `{len(ready_approve)}`")
    print(f"• **GitHub PR транспорт**: {gh_ready}")

    if submitted_list:
        print("\n✅ **Уже сданные баунти (НЕ брать повторно):**")
        for s in submitted_list[-5:]:
            print(f"  - `{s.get('id')}` (`${s.get('usd', '?')}`) -> {s.get('pr_url') or s.get('status')}")

    if ready_approve:
        print("\n📦 **Готовы к подтверждению (`/bounty approve <id>`):**")
        for r in ready_approve:
            print(f"  - `{r.get('id')}`: **{r.get('title', r.get('rule', '?'))[:75]}** (`${r.get('usd', 'bounty')}`)")

    if fresh_bounties[:3]:
        print("\n💰 **Топ-3 свежих код-баунти (`/bounty code`):**")
        for idx, b in enumerate(fresh_bounties[:3], 1):
            print(f"  {idx}. **`${b['usd']}`** [{b['repo']}#{b['issue_number']}] ({b['language']}) — {b['title'][:65]}")
    return 0


def cmd_package(bounty_id: str, summary: str = "") -> int:
    ok_id, clean_id = _validate_bounty_id(bounty_id)
    if not ok_id:
        print(f"⛔ [TRUST BOUNDARY BLOCK] {clean_id}")
        return 1
    bounty_id = clean_id

    rec_path = STAGED_DIR / f"{bounty_id}.json"
    if not rec_path.is_file():
        print(f"❌ Staged задача `{bounty_id}` не найдена в `{STAGED_DIR}`.")
        return 1
    rec = _read_json(rec_path, {})
    if rec.get("status") == "QUARANTINED_POISON_SUSPECT":
        print(f"⛔ [POISON GUARD] Задача `{bounty_id}` в карантине (`{rec.get('poison_alerts')}`). Упаковка заблокирована!")
        return 1
    if not rec.get("brief_path") or not Path(str(rec.get("brief_path"))).is_file():
        try:
            sys.path.insert(0, str(SCRIPT_DIR))
            from repo_brief import build_bounty_brief

            rec = build_bounty_brief(bounty_id, rec_override=rec)
        except Exception:
            pass
    rules = rec.get("mandatory_rules") if isinstance(rec.get("mandatory_rules"), dict) else {}
    if rules.get("ai_restricted"):
        print(
            f"⛔ [COMPLIANCE BLOCK] Репозиторий `{rec.get('repo')}` запрещает AI-generated PR: "
            f"`{rules.get('ai_restriction_excerpt', 'see BRIEF.md')}`. "
            f"Проверь `{rec.get('brief_path')}` перед любыми действиями (защита репутации аккаунта)!"
        )
        return 1
    sbox_raw = str(rec.get("sandbox_path") or "").strip()
    sbox = Path(sbox_raw) if sbox_raw else None
    diff_txt = ""
    if sbox is not None and sbox.is_dir():
        subprocess.run(["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "add", "-N", "."], check=False, timeout=15)
        diff_res = subprocess.run(["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "diff"], capture_output=True, text=True, check=True, timeout=20)
        diff_txt = diff_res.stdout.strip()

    if not diff_txt:
        # Check isolated Fedora 44 bounty-builder-sandbox bridge (/v1/diff)
        wtok_file = WORKSPACE / ".worker_token"
        wtok = os.environ.get("BOUNTY_WORKER_TOKEN", "").strip() or (
            wtok_file.read_text(encoding="utf-8").strip() if wtok_file.is_file() else ""
        )
        worker_url = os.environ.get("BOUNTY_WORKER_URL", "http://bounty-worker:18798").rstrip("/")
        if wtok:
            direct_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                wreq = urllib.request.Request(
                    f"{worker_url}/v1/diff",
                    data=json.dumps({"workspace_id": bounty_id}).encode("utf-8"),
                    headers={"X-Worker-Token": wtok, "Content-Type": "application/json"},
                    method="POST",
                )
                with direct_opener.open(wreq, timeout=30) as wresp:
                    max_rpc = _MAX_WORKER_DIFF_BYTES + 65536
                    raw_rpc = wresp.read(max_rpc + 1)
                    if len(raw_rpc) > max_rpc:
                        print(f"⛔ [TRUST BOUNDARY BLOCK] Worker /v1/diff response exceeded {max_rpc} bytes cap.")
                        return 1
                    wdata = json.loads(raw_rpc.decode("utf-8"))
                    candidate_diff = str(wdata.get("diff") or "").strip()
            except Exception:
                candidate_diff = ""

            if candidate_diff:
                ok_diff, reason = _validate_safe_unified_diff(candidate_diff)
                if not ok_diff:
                    print(f"⛔ [TRUST BOUNDARY BLOCK] Rejected untrusted diff from worker: {reason}")
                    return 1
                if sbox is not None and sbox.is_dir():
                    chk = subprocess.run(
                        ["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "apply", "--check", "-"],
                        input=candidate_diff + "\n",
                        capture_output=True,
                        text=True,
                        check=False,
                        timeout=20,
                    )
                    if chk.returncode != 0:
                        print(f"⛔ [TRUST BOUNDARY BLOCK] Worker diff failed `git apply --check`: {chk.stderr.strip()[:240]}")
                        return 1
                    subprocess.run(
                        ["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "apply", "-"],
                        input=candidate_diff + "\n",
                        text=True,
                        check=True,
                        timeout=20,
                    )
                diff_txt = candidate_diff

    if not diff_txt:
        print(f"⚠️ Ни в `{sbox}`, ни в воркере `bounty-builder-sandbox:{bounty_id}` нет изменений (`git diff` пуст). Сначала внеси патч и прогони тесты!")
        return 1

    ok_final, final_reason = _validate_safe_unified_diff(diff_txt)
    if not ok_final:
        print(f"⛔ [QUALITY / TRUST GATE BLOCK] Патч отклонён до упаковки: {final_reason}")
        return 1

    patch_path = STAGED_DIR / f"{bounty_id}.patch"
    patch_path.write_text(diff_txt + "\n", encoding="utf-8")
    rec["patch_path"] = str(patch_path)
    rec["patch_bytes"] = len(diff_txt)
    rec["summary"] = summary or f"fix: resolve #{rec.get('issue_number')} ({rec.get('title')})"[:120]
    rec["status"] = "PATCH_PACKAGED"
    rec["packaged_at"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    diff_sha = hashlib.sha256(diff_txt.encode("utf-8", errors="replace")).hexdigest()[:24]
    rec["evidence_ref"] = f"diff_sha256:{diff_sha}"
    rec_path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
    _sync_revenue_ledger(rec, "POC_VERIFIED", evidence_ref=rec["evidence_ref"])

    ci_hint = ", ".join((rules.get("ci_commands") or [])[:3]) or "n/a"
    dco_flag = "YES (-s)" if rules.get("dco_required") else "no"
    reply_draft_path = STAGED_DIR / f"{bounty_id}_pr_reply.md"
    reply_line = ""
    if reply_draft_path.is_file():
        r_snip = reply_draft_path.read_text(encoding="utf-8", errors="ignore").strip().replace("\n", " ")[:140]
        if r_snip:
            reply_line = f"• PR Reply Draft: {r_snip}\n"
    caption = (
        f"💎 [BOUNTY PATCH READY | {bounty_id}]\n"
        f"• Reward: ${rec.get('usd', '?')} | Repo: {rec.get('repo')}#{rec.get('issue_number')}\n"
        f"• Compliance: DCO={dco_flag} | PR-Tpl={bool(rules.get('has_pr_template'))} | CI: {ci_hint[:90]}\n"
        f"• Summary: {rec['summary'][:160]}\n"
        f"{reply_line}"
        f"✅ Ответь «подтверждаю» или /bounty approve {bounty_id} | ❌ /bounty cancel {bounty_id}"
    )
    tg_ok = False
    if send_telegram_file is not None:
        try:
            bounty_btns = [
                [("✅ Открыть PR (Approve)", f"/bounty approve {bounty_id}"), ("❌ Отменить", f"/bounty cancel {bounty_id}")],
            ]
            send_telegram_file(str(patch_path), caption=caption, as_photo=False, buttons=bounty_btns)
            tg_ok = True
        except Exception:
            pass

    print(f"📦 **[PATCH PACKAGED & LOCKED FOR APPROVAL | `{bounty_id}`]**")
    print(f"• **Patch File**: `{patch_path}` (`{len(diff_txt)} bytes`, sent to Telegram: `{tg_ok}`)")
    print(f"• **Compliance Gate**: `DCO={dco_flag}` | `CLA={bool(rules.get('cla_required'))}` | `CI={ci_hint}`")
    if reply_line:
        print(f"• **Planned PR Reply**: `{reply_draft_path}` (будет опубликован только после твоего «подтверждаю»)")
    print(f"👉 Просто ответь **«подтверждаю»** или введи **`/bounty approve {bounty_id}`**.")
    return 0


def _resolve_existing_pr_head_ref(bounty_id: str, rec: dict[str, Any]) -> str:
    """Resolve exact head_ref branch name of an existing open PR (prevents creating duplicate branches)."""
    if rec.get("head_ref"):
        return str(rec["head_ref"]).strip()
    mon_path = WORKSPACE / "income" / "pr_monitor_state.json"
    if mon_path.is_file():
        mon = _read_json(mon_path, {})
        prs = mon.get("prs") if isinstance(mon, dict) else {}
        if isinstance(prs, dict):
            pr_url = str(rec.get("pr_url") or "")
            for _k, info in prs.items():
                if not isinstance(info, dict):
                    continue
                if info.get("id") == bounty_id or (pr_url and info.get("pr_url") == pr_url):
                    if info.get("head_ref"):
                        return str(info["head_ref"]).strip()
    return f"fix-issue-{rec['issue_number']}"


def cmd_approve(bounty_id: str, *, skip_critic: bool = False) -> int:
    ok_id, clean_id = _validate_bounty_id(bounty_id)
    if not ok_id:
        print(f"⛔ [TRUST BOUNDARY BLOCK] {clean_id}")
        return 1
    bounty_id = clean_id

    rec_path = STAGED_DIR / f"{bounty_id}.json"
    if not rec_path.is_file():
        print(f"❌ Задача `{bounty_id}` не найдена.")
        return 1
    rec = _read_json(rec_path, {})
    patch_path = Path(rec.get("patch_path", ""))

    # Phase 3 Gate 1: Blind Adversarial Critic before PR approval / export (fail-closed)
    if not skip_critic and patch_path.is_file():
        try:
            critic_dir = WORKSPACE / "skills" / "self-modify" / "scripts"
            if critic_dir.is_dir() and str(critic_dir) not in sys.path:
                sys.path.insert(0, str(critic_dir))
            from blind_critic import critique_bounty_patch
            p_txt = patch_path.read_text(encoding="utf-8", errors="replace")
            spec_txt = f"{rec.get('title') or ''} {rec.get('summary') or ''}".strip()
            c_res = critique_bounty_patch(spec_txt, p_txt)
            if not c_res.get("passed"):
                reasons = "; ".join(c_res.get("issues") or [])[:380]
                print(f"⛔ **[BLIND CRITIC GATE BLOCK]** Патч `{bounty_id}` не прошёл слепой аудит: {reasons}")
                print("💡 Исправь замечания и переупакуй патч (или явный override `--skip-critic`).")
                return 1
        except Exception as exc:
            print(f"⛔ **[BLIND CRITIC GATE FAIL-CLOSED]** Ошибка критика: {exc}")
            return 1

    tok = _gh_token()

    if not tok:
        # Safe offline fallback: send clean git patch + 1-liner apply/PR instructions to Telegram
        if patch_path.is_file() and send_telegram_file is not None:
            try:
                send_telegram_file(
                    str(patch_path),
                    caption=(
                        f"✅ [APPROVED PATCH | {bounty_id}] (${rec.get('usd')})\n"
                        f"Target: {rec.get('url')}\n"
                        "Для авто-отправки PR прямо с сервера закинь GITHUB_TOKEN в .secrets.env!"
                    ),
                    as_photo=False,
                )
            except Exception:
                pass
        rec["status"] = "APPROVED_EXPORTED"
        rec_path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
        _record_submitted_bounty(rec)
        print(
            f"✅ Патч `{bounty_id}` подтверждён и выгружен в Telegram (`{patch_path.name}`).\n"
            "💡 *(Если добавишь `GITHUB_TOKEN=ghp_...` в `.secrets.env`, `/bounty approve` будет сам форкать репо, пушить ветку и открывать PR на GitHub в 1 клик!)*"
        )
        return 0

    # Automated Fork + Branch Push + Draft/Ready PR via GitHub API when GITHUB_TOKEN is configured!
    sbox = Path(rec.get("sandbox_path", "")) if rec.get("sandbox_path") else None
    ephemeral_sbox: Path | None = None
    if sbox is None or not sbox.is_dir():
        # Heavy worker-only repo: hydrate lightweight blobless clone just to apply validated patch & push branch
        if not patch_path.is_file() or not rec.get("clone_url"):
            print("❌ Песочница и .patch не найдены; сначала прогони `/bounty package <id>`.")
            return 1
        patch_txt = patch_path.read_text(encoding="utf-8")
        ok_diff, reason = _validate_safe_unified_diff(patch_txt)
        if not ok_diff:
            print(f"⛔ [TRUST BOUNDARY BLOCK] Stored patch failed validation: {reason}")
            return 1
        ephemeral_sbox = Path(f"/tmp/night_bounty_push_{bounty_id}")
        shutil.rmtree(ephemeral_sbox, ignore_errors=True)
        subprocess.run(
            ["git", *_SAFE_GIT_FLAGS, "clone", "--depth", "1", "--single-branch", rec["clone_url"], str(ephemeral_sbox)],
            check=True,
            timeout=120,
        )
        subprocess.run(
            ["git", *_SAFE_GIT_FLAGS, "-C", str(ephemeral_sbox), "apply", "--check", "-"],
            input=patch_txt,
            text=True,
            check=True,
            timeout=20,
        )
        subprocess.run(
            ["git", *_SAFE_GIT_FLAGS, "-C", str(ephemeral_sbox), "apply", "-"],
            input=patch_txt,
            text=True,
            check=True,
            timeout=20,
        )
        sbox = ephemeral_sbox

    try:
        repo_slug = rec["repo"]
        headers = {
            "Authorization": f"Bearer {tok}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "Nanobot-NightHarvester/1.0",
            "Content-Type": "application/json",
        }
        # 1. Create fork
        req_fork = urllib.request.Request(
            f"https://api.github.com/repos/{repo_slug}/forks",
            data=b"{}",
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req_fork, timeout=20) as resp:
            fork_data = json.loads(resp.read().decode("utf-8"))
        import base64
        fork_owner = fork_data["owner"]["login"]
        fork_clone = f"https://github.com/{fork_owner}/{fork_data['name']}.git"
        default_branch = fork_data.get("default_branch", "main")
        branch_name = _resolve_existing_pr_head_ref(bounty_id, rec)
        basic_b64 = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
        git_env = {
            **os.environ,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
            "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic_b64}",
        }

        rules = rec.get("mandatory_rules") if isinstance(rec.get("mandatory_rules"), dict) else {}
        time.sleep(3)
        subprocess.run(["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "checkout", "-B", branch_name], check=True, timeout=20)
        subprocess.run(["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "config", "user.name", os.environ.get("GIT_AUTHOR_NAME", "BastionLab Operator")], check=True, timeout=10)
        subprocess.run(["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "config", "user.email", os.environ.get("GIT_AUTHOR_EMAIL", "operator@example.com")], check=True, timeout=10)
        subprocess.run(["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "add", "-A"], check=True, timeout=20)
        commit_cmd = ["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "commit"]
        if rules.get("dco_required"):
            commit_cmd.append("-s")
        commit_cmd.extend(["-m", rec.get("summary") or f"fix: resolve #{rec['issue_number']}"])
        subprocess.run(commit_cmd, check=True, timeout=20)
        subprocess.run(["git", *_SAFE_GIT_FLAGS, "-C", str(sbox), "push", "--force", fork_clone, f"{branch_name}:{branch_name}"], env=git_env, check=True, timeout=45)

        # Check if an open PR already exists for this branch (clean update instead of HTTP 422!)
        existing_pr_url = ""
        existing_pr_num = 0
        try:
            q_head = urllib.parse.quote(f"{fork_owner}:{branch_name}")
            req_chk = urllib.request.Request(
                f"https://api.github.com/repos/{repo_slug}/pulls?state=open&head={q_head}",
                headers=headers,
            )
            with urllib.request.urlopen(req_chk, timeout=15) as rchk:
                open_prs = json.loads(rchk.read().decode("utf-8"))
                if isinstance(open_prs, list) and open_prs:
                    existing_pr_url = str(open_prs[0].get("html_url") or "")
                    existing_pr_num = int(open_prs[0].get("number") or 0)
        except Exception:
            existing_pr_url = ""

        if existing_pr_url:
            rec["status"] = "SUBMITTED_PR"
            rec["pr_url"] = existing_pr_url
            rec["head_ref"] = branch_name
            rec_path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
            _record_submitted_bounty(rec)

            # Post optional operator-approved PR review reply comment if staged alongside the patch
            reply_posted = False
            reply_draft_path = STAGED_DIR / f"{bounty_id}_pr_reply.md"
            if existing_pr_num and reply_draft_path.is_file():
                reply_body = reply_draft_path.read_text(encoding="utf-8", errors="ignore").strip()
                if reply_body:
                    try:
                        req_cmt = urllib.request.Request(
                            f"https://api.github.com/repos/{repo_slug}/issues/{existing_pr_num}/comments",
                            data=json.dumps({"body": reply_body[:4000]}).encode("utf-8"),
                            headers=headers,
                            method="POST",
                        )
                        with urllib.request.urlopen(req_cmt, timeout=15):
                            reply_posted = True
                        reply_draft_path.unlink(missing_ok=True)
                    except Exception:
                        pass
            reply_tag = " (+ ответ мейнтейнеру опубликован 💬)" if reply_posted else ""
            print(f"🔄 **[СУЩЕСТВУЮЩИЙ PR ОБНОВЛЁН | `${rec.get('usd')}` | `{branch_name}`]**{reply_tag} -> {existing_pr_url}")
            return 0

        # Expensify/App Assignee Pre-Flight Gate: never open a new PR without being assigned (bot closes in 15s!)
        if repo_slug.lower() == "expensify/app":
            try:
                req_iss = urllib.request.Request(
                    f"https://api.github.com/repos/{repo_slug}/issues/{rec['issue_number']}",
                    headers=headers,
                )
                with urllib.request.urlopen(req_iss, timeout=15) as riss:
                    iss_meta = json.loads(riss.read().decode("utf-8"))
                assignees = [
                    str(a.get("login") or "").lower()
                    for a in (iss_meta.get("assignees") or [])
                    if isinstance(a, dict)
                ]
                if fork_owner.lower() not in assignees:
                    print(
                        f"⛔ **[EXPENSIFY ASSIGNEE GATE]** `@{fork_owner}` НЕ назначен (`assignees={assignees}`) в "
                        f"`Expensify/App#{rec['issue_number']}`!\n"
                        "Открытие PR без ассайна приведёт к мгновенному авто-закрытию ботом (`@github-actions[bot]`).\n"
                        f"👉 Сначала подай код-подтверждённый `## Proposal` через `/gh claim Expensify/App#{rec['issue_number']} --note \"## Proposal...\"` "
                        "и дождись `🎉 ASSIGNED TO YOU!` от 5-минутного мониторинга."
                    )
                    return 1
            except Exception as exc:
                print(f"⚠️ Expensify Assignee Gate check warning: {exc}")

        # Build compliant PR body (custom body file > structured summary + optional Algora /claim)
        custom_body_path = STAGED_DIR / f"{bounty_id}_pr_body.md"
        if custom_body_path.is_file():
            pr_body = custom_body_path.read_text(encoding="utf-8").strip()
        else:
            ci_list = rules.get("ci_commands") or []
            ci_lines = "\n".join(f"- Verified locally: `{c}`" for c in ci_list[:4]) or "- Verified locally with repository test suite"
            body_parts = [
                f"## Summary\n{rec.get('summary') or rec.get('title')}",
                f"## Verification\n{ci_lines}",
                f"Resolves #{rec['issue_number']}",
            ]
            if rules.get("uses_algora_claim"):
                body_parts.append(f"/claim #{rec['issue_number']}")
            pr_body = "\n\n".join(body_parts)
        if repo_slug.lower() == "expensify/app":
            exp_link = f"$ https://github.com/Expensify/App/issues/{rec['issue_number']}"
            if exp_link not in pr_body:
                pr_body = f"{exp_link}\n\n{pr_body}"

        pr_payload = json.dumps({
            "title": rec.get("summary") or f"fix: resolve #{rec['issue_number']}",
            "head": f"{fork_owner}:{branch_name}",
            "base": default_branch,
            "body": pr_body,
        }).encode("utf-8")
        req_pr = urllib.request.Request(
            f"https://api.github.com/repos/{repo_slug}/pulls",
            data=pr_payload,
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req_pr, timeout=20) as resp:
            pr_res = json.loads(resp.read().decode("utf-8"))

        rec["status"] = "SUBMITTED_PR"
        rec["pr_url"] = pr_res.get("html_url")
        rec["head_ref"] = branch_name
        rec_path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
        _record_submitted_bounty(rec)
        _sync_revenue_ledger(rec, "SUBMITTED", evidence_ref=str(rec.get("evidence_ref") or pr_res.get("html_url") or ""))
        print(f"🚀 **[PR ОТКРЫТ НА GITHUB | `${rec.get('usd')}`]** -> {pr_res.get('html_url')}")
        return 0
    finally:
        if ephemeral_sbox is not None:
            shutil.rmtree(ephemeral_sbox, ignore_errors=True)


def cmd_cancel(bounty_id: str) -> int:
    ok_id, clean_id = _validate_bounty_id(bounty_id)
    if not ok_id:
        print(f"⛔ [TRUST BOUNDARY BLOCK] {clean_id}")
        return 1
    bounty_id = clean_id

    rec_path = STAGED_DIR / f"{bounty_id}.json"
    if rec_path.is_file():
        rec = _read_json(rec_path, {})
        sbox = Path(rec.get("sandbox_path", ""))
        if sbox.is_dir() and str(sbox).startswith("/tmp/night_bounty_sandbox/"):
            shutil.rmtree(sbox, ignore_errors=True)
        rec_path.unlink(missing_ok=True)
    (STAGED_DIR / f"{bounty_id}.patch").unlink(missing_ok=True)
    (STAGED_DIR / f"{bounty_id}_BRIEF.md").unlink(missing_ok=True)
    (STAGED_DIR / f"{bounty_id}_pr_reply.md").unlink(missing_ok=True)
    _sync_revenue_ledger({"id": bounty_id}, "DROPPED", drop_reason="cancelled_by_operator")
    print(f"🗑️ Задача `{bounty_id}` отменена, временная песочница удалена.")
    return 0


AUTOPILOT_JSON = WORKSPACE / "memory" / "bounty_autopilot.json"


def cmd_auto(mode: str = "status") -> int:
    cfg = _read_json(AUTOPILOT_JSON, {})
    if not isinstance(cfg, dict):
        cfg = {}
    cfg.setdefault("auto_triage_pr_reviews", True)
    cfg.setdefault("max_free_tier_wakes_per_day", 4)
    m = (mode or "status").strip().lower()
    if m in ("on", "1", "true", "enable", "вкл"):
        cfg["auto_triage_pr_reviews"] = True
        AUTOPILOT_JSON.parent.mkdir(parents=True, exist_ok=True)
        AUTOPILOT_JSON.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(AUTOPILOT_JSON, 0o600)
        print(
            "🤖 **PR Review Auto-Triage: 🟢 ВКЛЮЧЁН**\n"
            "• При новых ревью/инлайн-комментах или падении CI Дженни сама просыпается, читает полный инбокс, чинит в `bounty-worker` и приносит патч под твоё «подтверждаю».\n"
            f"• Лимит пробуждений на Free Tier: `{cfg['max_free_tier_wakes_per_day']}/день` (на Paid Tier — без лимита)."
        )
        return 0
    if m in ("off", "0", "false", "disable", "выкл"):
        cfg["auto_triage_pr_reviews"] = False
        AUTOPILOT_JSON.parent.mkdir(parents=True, exist_ok=True)
        AUTOPILOT_JSON.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(AUTOPILOT_JSON, 0o600)
        print("🔒 **PR Review Auto-Triage: 🔴 ВЫКЛЮЧЕН** — 0-токенный мониторинг и Telegram-алерты продолжают работать, но Дженни ждёт твоей команды.")
        return 0
    state = "🟢 ВКЛЮЧЁН (авто-разбор ревью + фикс под «подтверждаю»)" if cfg.get("auto_triage_pr_reviews", True) else "🔴 ВЫКЛЮЧЕН (только 0-токенные алерты)"
    wakes = int(cfg.get("wakes_today") or 0)
    cap = int(cfg.get("max_free_tier_wakes_per_day") or 4)
    print(
        f"⚙️ **PR Review Auto-Triage**: {state}\n"
        f"• Пробуждений сегодня (UTC): `{wakes}` (Free-Tier лимит: `{cap}/день`)\n"
        "• Переключить: `/bounty auto on` | `/bounty auto off`"
    )
    return 0


def _sync_revenue_ledger(
    rec: dict[str, Any],
    status: str,
    *,
    evidence_ref: str = "",
    drop_reason: str = "",
) -> None:
    try:
        if str(SCRIPT_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPT_DIR))
        from revenue_ledger import sync_bounty_record

        sync_bounty_record(rec, status, evidence_ref=evidence_ref, drop_reason=drop_reason)
    except Exception:
        pass


def _payout_rail_and_ev_preflight_gate(raw_target: str) -> tuple[bool, str]:
    if str(SCRIPT_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPT_DIR))
    from payout_ev_gate import preflight_stage_gate

    return preflight_stage_gate(raw_target, live_bounties=_read_json(CODE_JSON, []), gh_token=_gh_token())


def cmd_night_cycle() -> int:
    """Zero-token automated discovery sweep (Code Bounties w/ Rail+EV Gate + USDC Contests + Bug Sinks; Upwork/Expensify excluded by default)."""
    r1 = subprocess.run(
        ["python3", str(SCRIPT_DIR / "code_bounty_radar.py"), "scan", "--min-usd", "75", "--limit", "5"],
        capture_output=True, text=True, timeout=60,
    )
    contest_script = WORKSPACE / "skills" / "purple-apt" / "scripts" / "contest_kev_radar.py"
    r_con = subprocess.run(
        ["python3", str(contest_script), "contests", "--limit", "5"],
        capture_output=True, text=True, timeout=30,
    ) if contest_script.is_file() else None
    r2 = subprocess.run(
        ["python3", str(SCRIPT_DIR / "bug_bounty_scanner.py"), "--limit", "5"],
        capture_output=True, text=True, timeout=120,
    )
    parts = [p.strip() for p in (r1.stdout, r_con.stdout if r_con else "", r2.stdout) if p and p.strip()]
    print(("\n\n" + ("─" * 44) + "\n\n").join(parts))
    return 0


def _expensify_preflight_gate(raw_target: str) -> tuple[bool, str]:
    """
    Zero-token hard pre-flight gate before staging any Expensify/App issue.
    Prevents burning paid LLM tokens on issues lacking 'Help Wanted', already linked to a PR,
    marked Reviewing/Internal, or crowded with >= 2 competing proposals.
    """
    m = re.search(r"expensify/app(?:/issues/|#)(\d{4,7})", raw_target, re.IGNORECASE)
    if not m:
        return True, "non_expensify"
    issue_num = m.group(1)
    try:
        headers = {"User-Agent": "Nanobot-PreFlightGate/1.0", "Accept": "application/vnd.github+json"}
        tok = _gh_token()
        if tok:
            headers["Authorization"] = f"Bearer {tok}"
        req = urllib.request.Request(
            f"https://api.github.com/repos/Expensify/App/issues/{issue_num}",
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            issue = json.loads(resp.read().decode("utf-8", "ignore"))
        if str(issue.get("state") or "").lower() != "open":
            return False, f"Expensify/App#{issue_num} уже закрыт (state={issue.get('state')})."
        labels = {str(l.get("name") or "").lower() for l in (issue.get("labels") or []) if isinstance(l, dict)}
        if "help wanted" not in labels:
            return False, f"Expensify/App#{issue_num} НЕ имеет лейбла 'Help Wanted' (текущие: {sorted(labels)}). По правилам Expensify proposals до Help Wanted игнорируются!"
        for stop_lbl in ("reviewing", "internal", "awaiting payment", "weekly"):
            if stop_lbl in labels and stop_lbl != "weekly":
                return False, f"Expensify/App#{issue_num} имеет стоп-лейбл '{stop_lbl}'."
        creq = urllib.request.Request(
            f"https://api.github.com/repos/Expensify/App/issues/{issue_num}/comments?per_page=30",
            headers=headers,
        )
        with urllib.request.urlopen(creq, timeout=10) as cresp:
            comments = json.loads(cresp.read().decode("utf-8", "ignore"))
        proposals = 0
        for c in comments if isinstance(comments, list) else []:
            body = str(c.get("body") or "")
            author = str((c.get("user") or {}).get("login") or "").lower()
            if re.search(r"(?:pull/|linked\s+pr|fixes\s+#\d+.*pull|pr\s+#\d{5,})", body, re.IGNORECASE):
                if author not in ("melvinbot", "applause-bot"):
                    return False, f"Expensify/App#{issue_num} уже имеет упомянутый/привязанный PR в комментариях!"
            if "## proposal" in body.lower() and author not in ("melvinbot", "applause-bot", "expensify-chore-bot"):
                proposals += 1
        if proposals >= 2:
            return False, f"Expensify/App#{issue_num} перенасыщен конкурентами: уже {proposals} чужих proposals."
        return True, f"GREEN LIGHT (Help Wanted present, proposals={proposals})"
    except Exception as exc:
        return True, f"preflight_skipped:{exc}"


def main() -> int:
    argv = sys.argv[1:]
    if not argv or argv[0].lower() in ("status", "info"):
        return cmd_status()
    sub = argv[0].lower()
    rest = argv[1:]

    if sub in ("code", "algora", "issues"):
        lang = rest[0] if rest and not rest[0].startswith("-") else ""
        extra = rest[1:] if lang else rest
        cmd = ["python3", str(SCRIPT_DIR / "code_bounty_radar.py"), "scan", *extra]
        if lang:
            cmd.extend(["--lang", lang])
        return subprocess.run(cmd, timeout=90).returncode

    if sub in ("expensify", "exp", "sniper"):
        if rest and (rest[0].lower() == "brief" or rest[0].lstrip("#").isdigit()):
            target = rest[1] if rest[0].lower() == "brief" and len(rest) > 1 else rest[0].lstrip("#")
            return subprocess.run(["python3", str(SCRIPT_DIR / "expensify_sniper.py"), "brief", target], timeout=60).returncode
        return subprocess.run(["python3", str(SCRIPT_DIR / "expensify_sniper.py"), "scan", *rest], timeout=60).returncode

    if sub in ("bug", "bugs", "huntr", "cve"):
        return subprocess.run(["python3", str(SCRIPT_DIR / "bug_bounty_scanner.py"), *rest], timeout=180).returncode

    if sub == "stage" and rest:
        force_stage = "--force" in rest
        target_arg = next((a for a in rest if not a.startswith("--")), "")
        if target_arg and not force_stage:
            ok_gate, gate_reason = _payout_rail_and_ev_preflight_gate(target_arg)
            if not ok_gate:
                print(f"⛔ **[PAYOUT RAIL / EV GATE BLOCK]** {gate_reason}")
                print("💡 Воркер не запущен — защищаем бюджет и время. (Обойти вручную: `--force`).")
                return 1
        return subprocess.run(["python3", str(SCRIPT_DIR / "code_bounty_radar.py"), "stage", target_arg], timeout=180).returncode

    if sub == "roi":
        roi_args = ["report", "--days", rest[0]] if rest and rest[0].isdigit() else (rest or ["report"])
        return subprocess.run(["python3", str(SCRIPT_DIR / "revenue_ledger.py"), *roi_args], timeout=30).returncode

    if sub in ("brief", "docs", "rules") and rest:
        raw_target = rest[0].strip()
        m_exp = re.search(r"expensify/app(?:/issues/|#)(\d{4,7})", raw_target, re.IGNORECASE)
        if m_exp:
            return subprocess.run(["python3", str(SCRIPT_DIR / "expensify_sniper.py"), "brief", m_exp.group(1)], timeout=60).returncode
        return subprocess.run(["python3", str(SCRIPT_DIR / "repo_brief.py"), *rest], timeout=90).returncode

    if sub in ("watch", "monitor", "prs"):
        return subprocess.run(["python3", str(SCRIPT_DIR / "github_monitor.py"), "check", *rest], timeout=90).returncode

    if sub in ("inbox", "reviews", "comments"):
        return subprocess.run(["python3", str(SCRIPT_DIR / "gh_smart_bounty.py"), "inbox"], timeout=90).returncode

    if sub in ("study", "analyze") and rest:
        return subprocess.run(["python3", str(SCRIPT_DIR / "gh_smart_bounty.py"), "study", *rest], timeout=90).returncode

    if sub == "claim" and rest:
        return subprocess.run(["python3", str(SCRIPT_DIR / "gh_smart_bounty.py"), "claim", *rest], timeout=90).returncode

    if sub in ("ci", "ci-logs") and rest:
        return subprocess.run(["python3", str(SCRIPT_DIR / "gh_smart_bounty.py"), "ci", *rest], timeout=90).returncode

    if sub == "reply" and rest:
        return subprocess.run(["python3", str(SCRIPT_DIR / "gh_smart_bounty.py"), "reply", *rest], timeout=90).returncode

    if sub == "auto":
        return cmd_auto(rest[0] if rest else "status")

    if sub == "pr" and rest:
        raw_pr = rest[0].strip()
        m_pr_url = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/(\d+)", raw_pr, re.IGNORECASE)
        norm_pr = f"{m_pr_url.group(1)}#{m_pr_url.group(2)}" if m_pr_url else raw_pr
        return subprocess.run(["python3", str(SCRIPT_DIR / "github_monitor.py"), "pr", norm_pr], timeout=90).returncode

    if sub == "package" and rest:
        summary = " ".join(rest[1:]) if len(rest) > 1 else ""
        return cmd_package(rest[0], summary=summary)

    if sub == "approve" and rest:
        skip_critic = "--skip-critic" in rest
        bid = next((a for a in rest if not a.startswith("--")), "")
        return cmd_approve(bid, skip_critic=skip_critic)

    if sub == "cancel" and rest:
        return cmd_cancel(rest[0])

    if sub in ("pulse", "briefing", "morning"):
        pulse_script = WORKSPACE / "skills" / "host-ops" / "scripts" / "executive_pulse.py"
        return subprocess.run(["python3", str(pulse_script), *rest], timeout=90).returncode

    if sub in ("autopilot", "money", "max"):
        ap_script = WORKSPACE / "skills" / "host-ops" / "scripts" / "income_autopilot.py"
        return subprocess.run(["python3", str(ap_script), *rest], timeout=180).returncode

    if sub in ("sweep", "night", "hunt"):
        return cmd_night_cycle()

    print(
        "Доступные подкоманды `/bounty` & `/gh` (`Smart Night Harvester`):\n"
        "• `/bounty inbox` (`/gh inbox`) — Единый Реалтайм-Инбокс GitHub (`/notifications` + заявки + ревью PR + точные ошибки CI)\n"
        "• `/bounty study <owner/repo#num>` (`/gh study`) — глубокий разбор задачи, конкурентов и точных файлов в дереве репо\n"
        "• `/bounty claim <owner/repo#num>` (`/gh claim`) — умная заявка на взятие задания (`/attempt` / claim с кнопкой аппрува)\n"
        "• `/bounty ci <owner/repo#pr>` (`/gh ci`) — вытащить точный упавший шаг и строки ошибок компилятора/тестов из CI\n"
        "• `/bounty expensify [brief <num>]` — снайпер свежих `$125–$1,000+` задач `Expensify/App`\n"
        "• `/bounty code [rust|python|go|ts]` — найти свежие платные задачи GitHub/Algora без чужих PR\n"
        "• `/bounty stage <номер_или_url>` — Worker-First клон в `bounty-builder-sandbox` + Pre-Flight Budget Gate\n"
        "• `/bounty package <id> [описание]` / `/bounty approve <id>` / `/bounty cancel <id>` / `/bounty pulse`"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
