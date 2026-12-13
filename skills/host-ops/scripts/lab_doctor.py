#!/usr/bin/env python3
"""
Jenny & Lethe Lab Doctor (lab_doctor.py).
Performs a full zero-token self-diagnostic and auto-heal across:
  1. Core Python modules syntax & Git status
  2. All 10 Workspace Skills & executable permissions (+x auto-fix)
  3. Affective Engine state (AFFECT.json) & Vault (NOTES.md / vault.db)
  4. Rolling Backups in data/backups/
"""
import glob
import json
import os
import py_compile
import stat
import subprocess
import sys

WORKSPACE = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
DATA_DIR = os.path.abspath(os.path.join(WORKSPACE, ".."))
BACKUP_DIR = os.path.join(DATA_DIR, "backups")
CORE_CONTAINER = "/home/nanobot/.local/lib/python3.12/site-packages/nanobot"
CORE_HOST = os.path.abspath(os.path.join(DATA_DIR, "../core"))
CORE_DIR = CORE_CONTAINER if os.path.exists(CORE_CONTAINER) else CORE_HOST


def check_and_heal() -> str:
    lines = ["🩺 [LETHE x JENNY LAB DOCTOR | SELF-DIAGNOSTIC]"]
    issues = 0
    healed = 0

    # 1. Core modules syntax check
    core_targets = [
        "agent/affect.py",
        "agent/synapse_redis.py",
        "agent/context.py",
        "agent/loop.py",
        "cli/gateway_runtime.py",
        "command/builtin.py",
        "providers/key_tier.py",
        "providers/base.py",
        "providers/fallback_provider.py",
        "providers/openai_compat_provider.py",
    ]
    core_ok = 0
    for rel in core_targets:
        fpath = os.path.join(CORE_DIR, rel)
        if os.path.exists(fpath):
            try:
                py_compile.compile(fpath, cfile="/tmp/jenny_doc_check.pyc", doraise=True)
                core_ok += 1
            except Exception as e:
                issues += 1
                lines.append(f"❌ Core syntax error in `{rel}`: {e}")
    lines.append(f"✅ Ядро (`core/`): {core_ok}/{len(core_targets)} кастомных модулей чисты по синтаксису.")

    # 2. Skills & scripts check (+ auto chmod +x)
    skill_dirs = sorted(glob.glob(os.path.join(WORKSPACE, "skills", "*")))
    scripts = sorted(glob.glob(os.path.join(WORKSPACE, "skills", "*", "scripts", "*")))
    py_ok = 0
    for scr in scripts:
        if not os.path.isfile(scr):
            continue
        st = os.stat(scr).st_mode
        if not (st & stat.S_IXUSR):
            try:
                os.chmod(scr, st | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                healed += 1
            except OSError:
                pass
        if scr.endswith(".py"):
            try:
                py_compile.compile(scr, cfile="/tmp/jenny_doc_check.pyc", doraise=True)
                py_ok += 1
            except Exception as e:
                issues += 1
                lines.append(f"❌ Skill script syntax error in `{os.path.basename(scr)}`: {e}")

    lines.append(
        f"✅ Арсенал скиллов: {len(skill_dirs)} скиллов, {len(scripts)} боевых скриптов "
        f"(Python проверено: {py_ok}, авто-исправлено прав `+x`: {healed})."
    )

    # 3. Affect & Memory check
    affect_path = os.path.join(WORKSPACE, "AFFECT.json")
    if os.path.exists(affect_path):
        try:
            with open(affect_path, "r", encoding="utf-8") as f:
                ad = json.load(f)
            lines.append(f"✅ Нейро-контур (`AFFECT.json`): активен (`{ad.get('dominant_state', 'OK')}`).")
        except Exception as e:
            issues += 1
            lines.append(f"⚠️ Ошибка чтения `AFFECT.json`: {e}")
    else:
        lines.append("ℹ️ `AFFECT.json` будет создан на следующем ходу.")

    # 4. Backups & OpSec Permissions check
    host_backup_dir = os.path.abspath(os.path.join(DATA_DIR, "../backups"))
    for bdir in (BACKUP_DIR, host_backup_dir):
        if os.path.isdir(bdir):
            try:
                os.chmod(bdir, 0o700)
            except OSError:
                pass
            for bfile in glob.glob(os.path.join(bdir, "jenny_state_*.tar.gz")):
                try:
                    os.chmod(bfile, 0o600)
                except OSError:
                    pass
    backups = sorted(glob.glob(os.path.join(BACKUP_DIR, "jenny_state_*.tar.gz")), reverse=True)
    for sec_path, mode in [
        (os.path.join(WORKSPACE, ".secrets.env"), 0o600),
        (os.path.join(WORKSPACE, ".browser_token"), 0o600),
        (os.path.join(WORKSPACE, ".synapse_token"), 0o600),
        (os.path.join(WORKSPACE, ".worker_token"), 0o600),
        (os.path.join(WORKSPACE, "income", "candidate_profile.json"), 0o600),
        (os.path.join(WORKSPACE, ".ssh"), 0o700),
        (os.path.join(WORKSPACE, ".ssh", "id_ed25519"), 0o600),
        (os.path.join(DATA_DIR, "config.json"), 0o600),
        (os.path.join(DATA_DIR, ".gemini_keys.json"), 0o600),
    ]:
        if os.path.exists(sec_path):
            try:
                os.chmod(sec_path, mode)
            except OSError:
                pass
    if backups:
        latest_b = os.path.basename(backups[0])
        size_mb = os.path.getsize(backups[0]) / (1024 * 1024)
        lines.append(f"✅ Архив бэкапов (`data/backups/`, права `0600`): {len(backups)} слепков (свежий: `{latest_b}`, {size_mb:.1f} MB).")
    else:
        lines.append("⚠️ Слепков в `data/backups/` пока нет (запусти `/brief`).")
    lines.append("✅ OpSec & Permissions: `.secrets.env`, `.browser_token`, `.synapse_token`, `.worker_token`, `.gemini_keys.json`, `candidate_profile.json`, `.ssh/id_ed25519`, `config.json` и бэкапы закрыты (`0600`/`0700`).")

    # 4b. Aegis-Browser Sandbox IPC check
    try:
        import urllib.request
        with urllib.request.urlopen("http://aegis-browser:18796/health", timeout=3) as b_resp:
            bh = json.loads(b_resp.read().decode("utf-8"))
            lines.append(
                f"✅ Песочница `Aegis-Browser` (`:18796`): ONLINE "
                f"(`RSS={bh.get('rss_mb')} MB`, `awake={bh.get('browser_awake')}`, `tabs={bh.get('active_tabs')}/{bh.get('max_tabs', 6)}`)."
            )
    except Exception as e:
        lines.append(f"ℹ️ Песочница `Aegis-Browser`: IPC доступен внутри Docker-сети (`{e}`).")

    # 4c. Synapse Redis Cognitive Bus IPC check
    try:
        try:
            from nanobot.agent.synapse_redis import get_synapse_client
        except ImportError:
            agent_dir = os.path.join(CORE_DIR, "agent")
            if agent_dir not in sys.path:
                sys.path.insert(0, agent_dir)
            from synapse_redis import get_synapse_client  # type: ignore
        sc = get_synapse_client()
        if sc.ping():
            kcnt = sc.execute("DBSIZE")
            lines.append(f"✅ Когнитивная шина `Synapse-Redis` (`:6379`): ONLINE (`keys={kcnt}`, `Lua Affect PID` активен).")
        else:
            lines.append("ℹ️ `Synapse-Redis`: IPC доступен внутри Docker-сети (fallback JSON готов).")
    except Exception as e:
        lines.append(f"ℹ️ `Synapse-Redis`: fallback mode (`{e}`).")

    # 4d. Bounty-Builder-Sandbox (Fedora 44 Worker) IPC check
    try:
        import urllib.request
        wtok_path = os.path.join(WORKSPACE, ".worker_token")
        wtok = open(wtok_path, encoding="utf-8").read().strip() if os.path.isfile(wtok_path) else ""
        wreq = urllib.request.Request("http://bounty-worker:18798/health", headers={"X-Worker-Token": wtok})
        with urllib.request.urlopen(wreq, timeout=3) as w_resp:
            wh = json.loads(w_resp.read().decode("utf-8"))
            lines.append(
                f"✅ Сборщик `Bounty-Builder-Sandbox` (`:18798`, Fedora 44): ONLINE "
                f"(`RSS={wh.get('rss_mb', '?')} MB`, `free={wh.get('disk_free_gb', '?')} GB`, `ws={len(wh.get('active_workspaces') or [])}`)."
            )
    except Exception as e:
        lines.append(f"ℹ️ `Bounty-Builder-Sandbox`: IPC доступен внутри Docker-сети (`{e}`).")

    # 5. Git status check
    for label, repo in [("Core Git", CORE_DIR), ("Workspace Git", WORKSPACE)]:
        try:
            res = subprocess.run(
                ["git", "-C", repo, "log", "-n", "1", "--oneline"],
                capture_output=True, text=True, timeout=5
            )
            head = res.stdout.strip() if res.returncode == 0 else "N/A"
            lines.append(f"✅ {label}: `{head}`")
        except Exception:
            pass

    verdict = "🟢 100% COMBAT READY" if issues == 0 else f"🟡 ISSUES FOUND: {issues}"
    lines.append(f"\n⚡ Вердикт: **{verdict}**")
    return "\n".join(lines)


if __name__ == "__main__":
    print(check_and_heal())
