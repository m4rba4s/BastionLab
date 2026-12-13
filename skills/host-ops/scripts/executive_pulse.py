#!/usr/bin/env python3
"""
Zero-Token Executive Pulse (`executive_pulse.py` -> `/bounty pulse` & 08:30 daily cron).

Produces one compact, phone-friendly status briefing across all 4 containers,
backups, LLM quota tier, open GitHub PRs/CI, top fresh Expensify/Algora bounties,
and ATS pipeline — using strictly local state files + internal IPC health probes
(0 LLM tokens, 0 external API quota, 0 secrets logged).

Usage:
  executive_pulse.py [--notify-tg] [--quiet]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DATA_DIR = WORKSPACE.parent
SECRETS_FILE = WORKSPACE / ".secrets.env"
ENV_FILE = DATA_DIR.parent / ".env"


def _read_json(path: Path, default: Any) -> Any:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default
    return default


def _read_env_key(key: str) -> str:
    val = os.environ.get(key, "").strip()
    if val:
        return val
    for fp in (SECRETS_FILE, ENV_FILE):
        if fp.is_file():
            for line in fp.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith(f"{key}="):
                    v = line.split("=", 1)[1].strip().strip('"').strip("'")
                    if v:
                        return v
    return ""


def _resolve_tg_chat_id() -> str:
    cid = _read_env_key("TELEGRAM_USER_ID")
    if cid:
        return cid
    cfg = _read_json(DATA_DIR / "config.json", {})
    if isinstance(cfg, dict):
        allow = (cfg.get("channels") or {}).get("telegram", {}).get("allowFrom") or []
        if allow and isinstance(allow[0], str):
            return allow[0].split("|", 1)[0].strip()
    return ""


def _record_tg_mirror(source: str, text: str) -> None:
    try:
        import tempfile

        mpath = WORKSPACE / "memory" / "outbound_tg_mirror.jsonl"
        mpath.parent.mkdir(parents=True, exist_ok=True)
        existing = mpath.read_text(encoding="utf-8", errors="ignore").splitlines() if mpath.is_file() else []
        rec = json.dumps(
            {
                "ts": time.time(),
                "ts_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                "source": source,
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


def _send_tg_text(text: str) -> bool:
    try:
        if str(SCRIPT_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPT_DIR))
        from send_tg_file import send_telegram_text

        res = send_telegram_text(
            text[:3950],
            buttons=[
                [("🚀 Автопилот дохода", "/bounty autopilot"), ("🟣 Контесты USDC", "/purple contests")],
                [("🎯 Охота SK/CZ/PT", "/browse hunt --regions sk,cz,pt,eu --limit 12"), ("🚨 CISA KEV", "/purple kev")],
            ],
            mirror_source="executive_pulse",
        )
        if res.get("ok"):
            return True
    except Exception:
        pass

    tg_tok = _read_env_key("TELEGRAM_BOT_TOKEN")
    chat_id = _resolve_tg_chat_id()
    if not tg_tok or not chat_id:
        return False
    payload = urllib.parse.urlencode({"chat_id": chat_id, "text": text[:3950]}).encode("utf-8")
    req = urllib.request.Request(
        f"https://api.telegram.org/bot{tg_tok}/sendMessage",
        data=payload,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status == 200:
                _record_tg_mirror("executive_pulse", text)
                return True
            return False
    except Exception:
        return False


def _probe_sidecars() -> dict[str, Any]:
    out: dict[str, Any] = {
        "browser": {"online": False},
        "redis": {"online": False},
        "worker": {"online": False},
    }
    # 1. Aegis-Browser IPC
    try:
        with urllib.request.urlopen("http://aegis-browser:18796/health", timeout=2) as r:
            bh = json.loads(r.read(65536).decode("utf-8", "ignore"))
            out["browser"] = {
                "online": True,
                "rss_mb": bh.get("rss_mb", "?"),
                "awake": bool(bh.get("browser_awake")),
                "tabs": bh.get("active_tabs", 0),
            }
    except Exception:
        pass

    # 2. Synapse-Redis IPC
    try:
        from nanobot.agent.synapse_redis import get_synapse_client

        sc = get_synapse_client()
        if sc.ping():
            out["redis"] = {"online": True, "keys": sc.execute("DBSIZE")}
    except Exception:
        pass

    # 3. Bounty-Builder-Sandbox IPC
    try:
        wtok_path = WORKSPACE / ".worker_token"
        wtok = wtok_path.read_text(encoding="utf-8").strip() if wtok_path.is_file() else ""
        wreq = urllib.request.Request(
            "http://bounty-worker:18798/health",
            headers={"X-Worker-Token": wtok},
        )
        with urllib.request.urlopen(wreq, timeout=2) as r:
            wh = json.loads(r.read(65536).decode("utf-8", "ignore"))
            out["worker"] = {
                "online": True,
                "rss_mb": wh.get("rss_mb", "?"),
                "disk_free_gb": wh.get("disk_free_gb", "?"),
                "ws_count": len(wh.get("active_workspaces") or []),
            }
    except Exception:
        pass
    return out


def collect_snapshot(*, now_ts: float | None = None, probe_ipc: bool = True) -> dict[str, Any]:
    """Read-only zero-token aggregator across local workspace state and internal IPC sidecars."""
    now = now_ts if now_ts is not None else time.time()

    # Backups
    backups = sorted(glob.glob(str(DATA_DIR / "backups" / "jenny_state_*.tar.gz")), reverse=True)
    latest_backup = None
    if backups:
        bp = Path(backups[0])
        latest_backup = {
            "name": bp.name,
            "size_mb": round(bp.stat().st_size / (1024 * 1024), 1),
            "count": len(backups),
        }

    # Quota tier (NEVER touches or reads any API keys)
    gk = _read_json(DATA_DIR / ".gemini_keys.json", {})
    active_tier = str(gk.get("active_tier") or "free").lower() if isinstance(gk, dict) else "free"
    incidents_raw = _read_json(WORKSPACE / "memory" / "llm_incidents.json", [])
    incidents_24h = 0
    if isinstance(incidents_raw, list):
        for inc in incidents_raw:
            if isinstance(inc, dict) and float(inc.get("ts") or 0) >= (now - 86400):
                incidents_24h += 1

    # Autopilot flags
    b_auto = _read_json(WORKSPACE / "memory" / "bounty_autopilot.json", {})
    if not isinstance(b_auto, dict):
        b_auto = {}
    ats_auto = _read_json(WORKSPACE / "memory" / "ats_autopilot.json", {})
    if not isinstance(ats_auto, dict):
        ats_auto = {}

    # Open GitHub PRs
    pm = _read_json(WORKSPACE / "income" / "pr_monitor_state.json", {})
    open_prs: list[dict[str, Any]] = []
    if isinstance(pm, dict) and isinstance(pm.get("prs"), dict):
        for slug, info in pm["prs"].items():
            if not isinstance(info, dict) or info.get("state") != "open":
                continue
            open_prs.append({
                "slug": slug,
                "ci_state": str(info.get("ci_state") or "UNKNOWN"),
                "failed_checks": int(info.get("failed_checks") or 0),
                "human_feedback": int(info.get("human_feedback_count") or 0),
                "mergeable_state": str(info.get("mergeable_state") or ""),
            })
    pending_triage = len(pm.get("pending_triage") or []) if isinstance(pm, dict) else 0

    # Expensify Sniper + Code Bounties + Staged patches
    exp_state = _read_json(WORKSPACE / "income" / "expensify_sniper_state.json", {})
    exp_latest = exp_state.get("latest") if isinstance(exp_state, dict) else []
    exp_fresh = [x for x in (exp_latest or []) if isinstance(x, dict) and x.get("fresh_winnable")]
    code_bounties = _read_json(WORKSPACE / "income" / "live_code_bounties.json", [])
    code_cnt = len(code_bounties) if isinstance(code_bounties, list) else 0
    staged_dir = WORKSPACE / "income" / "bounty_staged"
    staged_patches = len(list(staged_dir.glob("*.patch"))) if staged_dir.is_dir() else 0

    # Purple-APT Contests & KEV + L2 Wallet
    p_contests = _read_json(WORKSPACE / "income" / "purple_intel" / "live_contests.json", [])
    p_contests_list = [c for c in p_contests if isinstance(c, dict)] if isinstance(p_contests, list) else []
    p_pool_usdc = sum(int(c.get("prize_usd") or 0) for c in p_contests_list)
    p_kevs = _read_json(WORKSPACE / "income" / "purple_intel" / "latest_kev.json", [])
    p_kev_cnt = len(p_kevs) if isinstance(p_kevs, list) else 0

    payout_state = _read_json(WORKSPACE / "memory" / "payout_tracker_state.json", {})
    evm_state = payout_state.get("evm") if isinstance(payout_state, dict) else {}

    # ATS pipeline (Honest VERIFIED_SENT + Regional SK/CZ/PT/EU radar)
    sent_apps = _read_json(WORKSPACE / "income" / "sent_applications.json", [])
    sent_list = [a for a in sent_apps if isinstance(a, dict)] if isinstance(sent_apps, list) else []
    sent_total = len(sent_list)
    verified_sent = sum(1 for a in sent_list if a.get("verified") is True)
    reg_jobs = _read_json(WORKSPACE / "income" / "live_ats_jobs.json", [])
    reg_jobs_cnt = len(reg_jobs) if isinstance(reg_jobs, list) else 0
    bt_raw = _read_json(WORKSPACE / "memory" / "browser_staged_tokens.json", {})
    ats_pending = 0
    if isinstance(bt_raw, dict):
        for tok_info in bt_raw.values():
            if not isinstance(tok_info, dict) or tok_info.get("submitted"):
                continue
            exp_at = float(tok_info.get("expires_at") or 0)
            if exp_at == 0 or exp_at > now:
                ats_pending += 1

    return {
        "utc_stamp": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)),
        "sidecars": _probe_sidecars() if probe_ipc else {"browser": {"online": False}, "redis": {"online": False}, "worker": {"online": False}},
        "backup": latest_backup,
        "quota": {
            "tier": active_tier,
            "incidents_24h": incidents_24h,
            "pr_auto_on": bool(b_auto.get("auto_triage_pr_reviews", True)),
            "pr_wakes_today": int(b_auto.get("wakes_today") or 0),
            "pr_wakes_cap": int(b_auto.get("max_free_tier_wakes_per_day") or 4),
            "ats_auto_on": bool(ats_auto.get("auto_submit_clean_ats", False)),
        },
        "prs": {
            "open": open_prs,
            "pending_triage": pending_triage,
        },
        "bounties": {
            "expensify_fresh_count": len(exp_fresh),
            "expensify_top": exp_fresh[:3],
            "code_radar_count": code_cnt,
            "staged_patches": staged_patches,
        },
        "purple": {
            "contests_count": len(p_contests_list),
            "contests_pool_usdc": p_pool_usdc,
            "kev_count": p_kev_cnt,
        },
        "l2_wallet": evm_state if isinstance(evm_state, dict) else {},
        "ats": {
            "sent_total": sent_total,
            "verified_sent": verified_sent,
            "pending_approval": ats_pending,
            "regional_radar": reg_jobs_cnt,
        },
    }


def build_pulse_report(snap: dict[str, Any]) -> str:
    """Pure, deterministic formatter for the Executive Pulse Telegram briefing."""
    sc = snap.get("sidecars") or {}
    br = sc.get("browser") or {}
    rd = sc.get("redis") or {}
    wk = sc.get("worker") or {}
    bk = snap.get("backup")
    q = snap.get("quota") or {}
    prs = snap.get("prs") or {}
    bnt = snap.get("bounties") or {}
    pur = snap.get("purple") or {}
    l2 = snap.get("l2_wallet") or {}
    ats = snap.get("ats") or {}

    br_s = f"🟢 {br.get('rss_mb', '?')}MB" if br.get("online") else "⚪ offline/host"
    rd_s = f"🟢 {rd.get('keys', '?')} keys" if rd.get("online") else "⚪ fallback"
    wk_s = (
        f"🟢 {wk.get('rss_mb', '?')}MB ({wk.get('disk_free_gb', '?')}GB free, ws={wk.get('ws_count', 0)})"
        if wk.get("online")
        else "⚪ offline/host"
    )
    bk_s = f"`{bk['name']}` ({bk['size_mb']}MB)" if isinstance(bk, dict) else "нет"

    tier_badge = "💳 PAID" if q.get("tier") == "paid" else "🆓 FREE"
    pr_auto = f"🟢 ({q.get('pr_wakes_today', 0)}/{q.get('pr_wakes_cap', 4)})" if q.get("pr_auto_on") else "🔴 OFF"
    ats_auto = "🟢 ON" if q.get("ats_auto_on") else "🟡 MANUAL"

    lines = [
        f"⚡ **[BASTIONLAB EXECUTIVE PULSE | {snap.get('utc_stamp', '')}]**",
        "",
        "🩺 **Стек & Бэкап:**",
        f"• Browser: {br_s} | Redis: {rd_s}",
        f"• Worker: {wk_s}",
        f"• Бэкап: {bk_s}",
        "",
        "🔑 **Квота & Автопилоты:**",
        f"• Tier: `{tier_badge}` | Инциденты 24ч: `{q.get('incidents_24h', 0)}`",
        f"• PR Auto-Triage: {pr_auto} | ATS Auto: {ats_auto}",
    ]
    if isinstance(l2, dict) and l2:
        arb = l2.get("Arbitrum") or {}
        base = l2.get("Base") or {}
        lines.append(
            f"• L2 Кошелёк: Arb `{arb.get('usdt', 0)} USDT / {arb.get('usdc', 0)} USDC` | Base `{base.get('usdc', 0)} USDC`"
        )
    lines.append("")

    open_list = prs.get("open") or []
    lines.append(f"🔀 **Открытые PR (`{len(open_list)}`) | В триаже: `{prs.get('pending_triage', 0)}`:**")
    if open_list:
        for pr in open_list[:5]:
            ci = pr.get("ci_state", "?")
            fail = int(pr.get("failed_checks") or 0)
            ci_icon = "❌" if fail > 0 or ci in ("FAILURE", "ERROR") else ("✅" if ci == "SUCCESS" else "⏳")
            fb = int(pr.get("human_feedback") or 0)
            lines.append(f"• `{pr['slug']}` — CI: {ci_icon} `{ci}` | ревью людей: `{fb}`")
    else:
        lines.append("• Нет открытых PR.")

    exp_top = bnt.get("expensify_top") or []
    lines.extend([
        "",
        f"💰 **Баунти-воронка (Expensify свежих: `{bnt.get('expensify_fresh_count', 0)}` | Radar: `{bnt.get('code_radar_count', 0)}` | Staged: `{bnt.get('staged_patches', 0)}`):**",
    ])
    if exp_top:
        for item in exp_top[:3]:
            badge = "🔥" if int(item.get("comments") or 99) <= 6 else "⚡"
            title = str(item.get("title") or "")[:62]
            lines.append(
                f"• {badge} **`${item.get('usd', 0)}`** `Expensify#{item.get('number')}` "
                f"(💬`{item.get('comments')}`, ⏱`{item.get('age_hours')}h`) — {title}"
            )
    else:
        lines.append("• Запусти `/bounty expensify` для обновления улова.")

    if pur:
        lines.append(
            f"🟣 **Purple-APT:** контестов `{pur.get('contests_count', 0)}` (`${int(pur.get('contests_pool_usdc') or 0):,} USDC`) | CISA KEV: `{pur.get('kev_count', 0)}`"
        )

    ver_txt = f" (verified=`{ats['verified_sent']}`)" if "verified_sent" in ats else ""
    reg_txt = f" | SK/CZ/PT/EU радар: `{ats['regional_radar']}`" if "regional_radar" in ats else ""
    lines.extend([
        "",
        f"💼 **ATS-отклики:** лог `{ats.get('sent_total', 0)}`{ver_txt} | ждут подтверждения: `{ats.get('pending_approval', 0)}`{reg_txt}",
        "💡 Команды: `/bounty autopilot` | `/purple contests` | `/browse stats` | `/bounty inbox`",
    ])
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="executive_pulse.py")
    p.add_argument("--notify-tg", action="store_true")
    p.add_argument("--quiet", action="store_true")
    ns = p.parse_args(argv)

    snap = collect_snapshot()
    report = build_pulse_report(snap)
    if ns.notify_tg:
        _send_tg_text(report)
    if not ns.quiet:
        print(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
