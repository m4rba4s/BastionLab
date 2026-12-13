#!/usr/bin/env python3
"""
Master Multi-Stream Income Autopilot (`income_autopilot.py`).

Runs all 4 zero-token revenue & career engines concurrently with live % progress
and verifiable proofs (`PROOF_VERIFIED`), delivering a unified actionable cockpit:
  1. Compact FAST-WIN Paid Code Bounties ($75–$650 across Algora, Opire & OSS)
  2. Fresh Winnable Expensify Bounties ($125–$1,000+ with Help Wanted & 0 proposals)
  3. Multi-Region SK / CZ / PT / EU Remote Engineering Vacancies (+ optional ATS auto-stage)
  4. Watch-Only Base/Arbitrum ETH/USDT/USDC Ledger & Open PR Merge Monitor
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
NIGHT_DIR = WORKSPACE / "skills" / "night-bounty" / "scripts"
BROWSER_DIR = WORKSPACE / "skills" / "stealth-browser" / "scripts"
PURPLE_DIR = WORKSPACE / "skills" / "purple-apt" / "scripts"
INCOME_DIR = WORKSPACE / "income"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
from progress_tracker import AutonomousProgressReporter  # noqa: E402


def _read_json(path: Path, default: Any) -> Any:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return default
    return default


def _run_cmd(cmd: list[str], timeout: int = 75) -> tuple[int, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, (res.stdout or "").strip()
    except Exception as exc:
        return 1, f"{type(exc).__name__}: {exc}"


def run_autopilot(*, auto_stage_jobs: int = 0, notify_tg: bool = True) -> int:
    rep = AutonomousProgressReporter(
        "Мульти-контурный комбайн дохода и ИБ (Bounties + Contests + SK/CZ/PT + L2)",
        category="income",
        notify_tg=notify_tg,
    ).start("Параллельный запуск 5 контуров дохода и ИБ (0 LLM-токенов)...", percent=10)

    tasks: dict[str, tuple[list[str], int]] = {
        "code_bounties": (["python3", str(NIGHT_DIR / "code_bounty_radar.py"), "scan", "--min-usd", "75", "--limit", "10"], 80),
        "expensify": (["python3", str(NIGHT_DIR / "expensify_sniper.py"), "scan"], 45),
        "jobs": (["python3", str(BROWSER_DIR / "ats_hunter.py"), "--regions", "sk,cz,pt,eu", "--limit", "16"], 60),
        "payouts": (["python3", str(SCRIPT_DIR / "payout_tracker.py"), "--notify-tg"], 35),
    }
    if (PURPLE_DIR / "contest_kev_radar.py").is_file():
        tasks["purple_contests"] = (["python3", str(PURPLE_DIR / "contest_kev_radar.py"), "all", "--limit", "6"], 35)

    outputs: dict[str, tuple[int, str]] = {}
    done_cnt = 0
    step_inc = max(12, int(72 / max(1, len(tasks))))
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        fut_map = {pool.submit(_run_cmd, cmd, tmo): name for name, (cmd, tmo) in tasks.items()}
        for fut in concurrent.futures.as_completed(fut_map):
            name = fut_map[fut]
            rc, out = fut.result()
            outputs[name] = (rc, out)
            done_cnt += 1
            pct = min(88, 12 + done_cnt * step_inc)
            rep.update(pct, f"Завершён контур `{name}` (exit={rc})")

    bounties = _read_json(INCOME_DIR / "live_code_bounties.json", [])
    fast_wins = [b for b in bounties if isinstance(b, dict) and b.get("fast_win")]
    total_bounty_usd = sum(int(b.get("usd") or 0) for b in bounties if isinstance(b, dict))

    contests = _read_json(INCOME_DIR / "purple_intel" / "live_contests.json", [])
    total_contest_usdc = sum(int(c.get("prize_usd") or 0) for c in contests if isinstance(c, dict))
    kevs = _read_json(INCOME_DIR / "purple_intel" / "latest_kev.json", [])

    jobs = _read_json(INCOME_DIR / "live_ats_jobs.json", [])
    reg_counts: dict[str, int] = {}
    for j in jobs if isinstance(jobs, list) else []:
        r = str(j.get("region") or "EU")
        reg_counts[r] = reg_counts.get(r, 0) + 1
    reg_str = ", ".join(f"{k}:{v}" for k, v in sorted(reg_counts.items())) or "0"

    rep.add_proof(
        "CODE_BOUNTIES",
        f"{len(bounties)} live (${total_bounty_usd} pool, FAST-WIN={len(fast_wins)})",
    )
    if contests or kevs:
        rep.add_proof(
            "PURPLE_CONTESTS",
            f"{len(contests)} Web3/Sys audits (${total_contest_usdc:,} USDC) | {len(kevs)} CISA KEV 0-days",
        )
    rep.add_proof("JOBS_SK_CZ_PT", f"{len(jobs)} open roles ({reg_str})")

    exp_out = outputs.get("expensify", (0, ""))[1]
    exp_hits = exp_out.count("Expensify/App#")
    rep.add_proof("EXPENSIFY", f"{exp_hits} fresh Help-Wanted targets")

    payout_state = _read_json(WORKSPACE / "memory" / "payout_tracker_state.json", {})
    evm_data = payout_state.get("evm") if isinstance(payout_state, dict) else {}
    if isinstance(evm_data, dict) and evm_data:
        arb = evm_data.get("Arbitrum") or {}
        base = evm_data.get("Base") or {}
        rep.add_proof(
            "L2_WALLET",
            f"Arb={arb.get('usdt', 0)} USDT/{arb.get('usdc', 0)} USDC | Base={base.get('usdc', 0)} USDC",
        )

    if auto_stage_jobs > 0 and jobs:
        rep.update(92, f"Авто-подготовка топ-{auto_stage_jobs} вакансии (ATS-PDF + Aegis-Browser)...")
        rc_st, out_st = _run_cmd(
            ["python3", str(BROWSER_DIR / "ats_hunter.py"), "--regions", "sk,cz,pt,eu", "--auto-stage", str(auto_stage_jobs)],
            timeout=130,
        )
        if rc_st == 0 and ("APPLICATION STAGED" in out_st or "AUTO-SUBMITTED" in out_st):
            rep.add_proof("ATS_STAGE", "Top regional vacancy staged/submitted with tailored ATS PDF")

    buttons: list[list[tuple[str, str]]] = [
        [("⚡ Стейдж Топ-1 Баунти", "/bounty stage 1"), ("🟣 Контесты USDC", "/purple contests")],
        [("🎯 Авто-подача SK/CZ/PT", "/browse hunt --regions sk,cz,pt,eu --auto-stage 2 --notify-tg"), ("🚨 CISA KEV", "/purple kev")],
        [("🔍 Инбокс PR ($500)", "/bounty inbox"), ("📊 Аудит заявок", "/browse stats")],
    ]

    summary = (
        f"Готово! Баунти: {len(bounties)} (${total_bounty_usd}) | Контесты: {len(contests)} (${total_contest_usdc:,} USDC) | "
        f"Expensify: {exp_hits} | Вакансии: {len(jobs)} ({reg_str})"
    )
    rep.finish(summary, ok=True, buttons=buttons)

    # Print structured console report
    print("🚀 **[INCOME & PURPLE-APT AUTOPILOT | CARBON MAX REPORT]**")
    print(f"• {summary}")
    if bounties[:4]:
        print("\n⚡ **Топ код-баунти к захвату (`/bounty stage 1`):**")
        for idx, b in enumerate(bounties[:4], 1):
            fw = " ⚡FAST-WIN" if b.get("fast_win") else ""
            print(f"  {idx}. `${b.get('usd')}`{fw} [{b.get('repo')}#{b.get('issue_number')}] ({b.get('language')}) — {str(b.get('title',''))[:68]}")
    if jobs[:4]:
        print("\n🎯 **Топ вакансии SK / CZ / PT / EU:**")
        for idx, j in enumerate(jobs[:4], 1):
            print(f"  {idx}. [{j.get('region')}|{j.get('ats')}] {j.get('company')} — {str(j.get('title',''))[:62]}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Multi-Stream Income Autopilot")
    ap.add_argument("--auto-stage-jobs", type=int, default=0)
    ap.add_argument("--no-tg", action="store_true")
    ns = ap.parse_args()
    return run_autopilot(auto_stage_jobs=ns.auto_stage_jobs, notify_tg=not ns.no_tg)


if __name__ == "__main__":
    raise SystemExit(main())
