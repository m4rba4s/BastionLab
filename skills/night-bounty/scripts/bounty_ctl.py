#!/usr/bin/env python3
"""
Unified Night Harvester Controller (`bounty_ctl.py` -> `/bounty`).

Combines:
  - Contour 1 (`code`): Paid GitHub / Algora / Polar Open-Source Code Bounties ($50-$10,000)
  - Contour 2 (`bug`): Huntr AI/ML & Rust OSS Bug-Bounty AST + Remote Sink Scanner ($500-$4,000)
  - Strict Two-Phase Lock (`package` -> Telegram diff/report preview -> `approve` / `cancel`)
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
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

if str(SEND_TG_SCRIPT.parent) not in sys.path:
    sys.path.insert(0, str(SEND_TG_SCRIPT.parent))
try:
    from send_tg_file import send_telegram_file
except Exception:
    send_telegram_file = None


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


def cmd_status() -> int:
    code_bounties = _read_json(CODE_JSON, [])
    bug_leads = _read_json(BUG_JSON, [])
    STAGED_DIR.mkdir(parents=True, exist_ok=True)
    staged_files = sorted(STAGED_DIR.glob("*.json"))
    staged_recs = [_read_json(f, {}) for f in staged_files]
    ready_approve = [r for r in staged_recs if r.get("status") in ("PATCH_PACKAGED", "POC_PACKAGED")]
    in_work = [r for r in staged_recs if r.get("status") == "STAGED_FOR_PATCH"]

    total_usd = sum(int(x.get("usd") or 0) for x in code_bounties if isinstance(x, dict))
    gh_ready = "🟢 GITHUB_TOKEN READY (1-click PR)" if _gh_token() else "🟡 PATCH-EXPORT MODE (добавь GITHUB_TOKEN в .secrets.env для авто-PR)"

    print("🏴‍☠️ **[NIGHT HARVESTER | DUAL BOUNTY ENGINE STATUS]**")
    print(f"• **Контур 1 (Paid Code Bounties)**: `{len(code_bounties)}` задач в радаре (пул наград: **`${total_usd}`**)")
    print(f"• **Контур 2 (OSS Bug-Bounty Sinks)**: `{len(bug_leads)}` высокоприоритетных стоков в базе")
    print(f"• **В песочнице на разборе**: `{len(in_work)}` | **Ждут твоего `/bounty approve`**: `{len(ready_approve)}`")
    print(f"• **GitHub PR транспорт**: {gh_ready}")

    if ready_approve:
        print("\n📦 **Готовы к подтверждению (`/bounty approve <id>`):**")
        for r in ready_approve:
            print(f"  - `{r.get('id')}`: **{r.get('title', r.get('rule', '?'))[:75]}** (`${r.get('usd', 'bounty')}`)")

    if code_bounties[:3]:
        print("\n💰 **Топ-3 свежих код-баунти (`/bounty code`):**")
        for idx, b in enumerate(code_bounties[:3], 1):
            print(f"  {idx}. **`${b['usd']}`** [{b['repo']}#{b['issue_number']}] ({b['language']}) — {b['title'][:65]}")
    return 0


def cmd_package(bounty_id: str, summary: str = "") -> int:
    rec_path = STAGED_DIR / f"{bounty_id}.json"
    if not rec_path.is_file():
        print(f"❌ Staged задача `{bounty_id}` не найдена в `{STAGED_DIR}`.")
        return 1
    rec = _read_json(rec_path, {})
    sbox = Path(rec.get("sandbox_path", ""))
    diff_txt = ""
    if sbox.is_dir():
        subprocess.run(["git", "-C", str(sbox), "add", "-N", "."], check=False)
        diff_res = subprocess.run(["git", "-C", str(sbox), "diff"], capture_output=True, text=True, check=True)
        diff_txt = diff_res.stdout.strip()

    if not diff_txt:
        # Check isolated Fedora 44 bounty-builder-sandbox bridge (/v1/diff)
        wtok_file = WORKSPACE / ".worker_token"
        wtok = wtok_file.read_text(encoding="utf-8").strip() if wtok_file.is_file() else os.environ.get("BOUNTY_WORKER_TOKEN", "")
        if wtok:
            try:
                wreq = urllib.request.Request(
                    "http://bounty-worker:18798/v1/diff",
                    data=json.dumps({"workspace_id": bounty_id}).encode("utf-8"),
                    headers={"X-Worker-Token": wtok, "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(wreq, timeout=30) as wresp:
                    wdata = json.loads(wresp.read().decode("utf-8"))
                    diff_txt = str(wdata.get("diff") or "").strip()
                    if diff_txt and sbox.is_dir():
                        subprocess.run(["git", "-C", str(sbox), "apply", "-"], input=diff_txt + "\n", text=True, check=False)
            except Exception:
                pass

    if not diff_txt:
        print(f"⚠️ Ни в `{sbox}`, ни в воркере `bounty-builder-sandbox:{bounty_id}` нет изменений (`git diff` пуст). Сначала внеси патч и прогони тесты!")
        return 1

    patch_path = STAGED_DIR / f"{bounty_id}.patch"
    patch_path.write_text(diff_txt + "\n", encoding="utf-8")
    rec["patch_path"] = str(patch_path)
    rec["patch_bytes"] = len(diff_txt)
    rec["summary"] = summary or f"Fix #{rec.get('issue_number')}: {rec.get('title')}"
    rec["status"] = "PATCH_PACKAGED"
    rec["packaged_at"] = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    rec_path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")

    caption = (
        f"💎 [BOUNTY PATCH READY | {bounty_id}]\n"
        f"• Reward: ${rec.get('usd', '?')} | Repo: {rec.get('repo')}#{rec.get('issue_number')}\n"
        f"• Summary: {rec['summary'][:180]}\n"
        f"✅ Подтвердить: /bounty approve {bounty_id} | ❌ Отмена: /bounty cancel {bounty_id}"
    )
    tg_ok = False
    if send_telegram_file is not None:
        try:
            send_telegram_file(str(patch_path), caption=caption, as_photo=False)
            tg_ok = True
        except Exception:
            pass

    print(f"📦 **[PATCH PACKAGED & LOCKED FOR APPROVAL | `{bounty_id}`]**")
    print(f"• **Patch File**: `{patch_path}` (`{len(diff_txt)} bytes`, sent to Telegram: `{tg_ok}`)")
    print(f"👉 Подтверди отправку командой **`/bounty approve {bounty_id}`**.")
    return 0


def cmd_approve(bounty_id: str) -> int:
    rec_path = STAGED_DIR / f"{bounty_id}.json"
    if not rec_path.is_file():
        print(f"❌ Задача `{bounty_id}` не найдена.")
        return 1
    rec = _read_json(rec_path, {})
    patch_path = Path(rec.get("patch_path", ""))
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
        print(
            f"✅ Патч `{bounty_id}` подтверждён и выгружен в Telegram (`{patch_path.name}`).\n"
            "💡 *(Если добавишь `GITHUB_TOKEN=ghp_...` в `.secrets.env`, `/bounty approve` будет сам форкать репо, пушить ветку и открывать PR на GitHub в 1 клик!)*"
        )
        return 0

    # Automated Fork + Branch Push + Draft/Ready PR via GitHub API when GITHUB_TOKEN is configured!
    sbox = Path(rec.get("sandbox_path", ""))
    if not sbox.is_dir():
        print("❌ Песочница уже очищена; пересоздай через `/bounty stage`.")
        return 1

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
    branch_name = f"fix-issue-{rec['issue_number']}"
    basic_b64 = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
    git_env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": "http.https://github.com/.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {basic_b64}",
    }

    time.sleep(3)
    subprocess.run(["git", "-C", str(sbox), "checkout", "-B", branch_name], check=True)
    subprocess.run(["git", "-C", str(sbox), "config", "user.name", os.environ.get("GIT_AUTHOR_NAME", "BastionLab Operator")], check=True)
    subprocess.run(["git", "-C", str(sbox), "config", "user.email", os.environ.get("GIT_AUTHOR_EMAIL", "operator@example.com")], check=True)
    subprocess.run(["git", "-C", str(sbox), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(sbox), "commit", "-m", rec.get("summary") or f"fix: resolve #{rec['issue_number']}"], check=True)
    subprocess.run(["git", "-C", str(sbox), "push", "--force", fork_clone, f"{branch_name}:{branch_name}"], env=git_env, check=True, timeout=45)

    pr_payload = json.dumps({
        "title": rec.get("summary") or f"fix: resolve #{rec['issue_number']}",
        "head": f"{fork_owner}:{branch_name}",
        "base": default_branch,
        "body": f"Resolves #{rec['issue_number']}\n\n/claim #{rec['issue_number']}",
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
    rec_path.write_text(json.dumps(rec, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"🚀 **[PR ОТКРЫТ НА GITHUB | `${rec.get('usd')}`]** -> {pr_res.get('html_url')}")
    return 0


def cmd_cancel(bounty_id: str) -> int:
    rec_path = STAGED_DIR / f"{bounty_id}.json"
    if rec_path.is_file():
        rec = _read_json(rec_path, {})
        sbox = Path(rec.get("sandbox_path", ""))
        if sbox.is_dir() and str(sbox).startswith("/tmp/night_bounty_sandbox/"):
            shutil.rmtree(sbox, ignore_errors=True)
        rec_path.unlink(missing_ok=True)
    (STAGED_DIR / f"{bounty_id}.patch").unlink(missing_ok=True)
    print(f"🗑️ Задача `{bounty_id}` отменена, временная песочница удалена.")
    return 0


def cmd_night_cycle() -> int:
    """Zero-token automated discovery sweep across BOTH contours (Code Bounties + Bug Bounties)."""
    r1 = subprocess.run(
        ["python3", str(SCRIPT_DIR / "code_bounty_radar.py"), "scan", "--min-usd", "75", "--limit", "5"],
        capture_output=True, text=True, timeout=60,
    )
    r2 = subprocess.run(
        ["python3", str(SCRIPT_DIR / "bug_bounty_scanner.py"), "--limit", "5"],
        capture_output=True, text=True, timeout=120,
    )
    print(r1.stdout.strip())
    print("\n" + ("─" * 44) + "\n")
    print(r2.stdout.strip())
    return 0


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
        return subprocess.run(cmd).returncode

    if sub in ("bug", "bugs", "huntr", "cve"):
        return subprocess.run(["python3", str(SCRIPT_DIR / "bug_bounty_scanner.py"), *rest]).returncode

    if sub == "stage" and rest:
        return subprocess.run(["python3", str(SCRIPT_DIR / "code_bounty_radar.py"), "stage", rest[0]]).returncode

    if sub == "package" and rest:
        summary = " ".join(rest[1:]) if len(rest) > 1 else ""
        return cmd_package(rest[0], summary=summary)

    if sub == "approve" and rest:
        return cmd_approve(rest[0])

    if sub == "cancel" and rest:
        return cmd_cancel(rest[0])

    if sub in ("sweep", "night", "hunt"):
        return cmd_night_cycle()

    print(
        "Доступные подкоманды `/bounty` (`Night Harvester`):\n"
        "• `/bounty status` — сводка обоих контуров (живые $$$ код-баунти + найденные уязвимые стоки + очередь на аппрув)\n"
        "• `/bounty code [rust|python|go|c++]` — найти свежие платные задачи GitHub/Algora без чужих PR\n"
        "• `/bounty stage <номер_или_url>` — безопасно склонировать задачу в `/tmp` (с проверкой `build.rs`/`setup.py` на бэкдоры)\n"
        "• `/bounty package <id> [описание]` — упаковать готовый `git diff` в `.patch` и прислать в Telegram на проверку\n"
        "• `/bounty approve <id>` / `/bounty cancel <id>` — подтвердить отправку PR / отменить\n"
        "• `/bounty bug [owner/repo]` — прогнать AST + AI-Sink баг-баунти сканер по целям Huntr/OSS\n"
        "• `/bounty sweep` — полный двойной прогон обоих контуров разом (`0` токенов)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
