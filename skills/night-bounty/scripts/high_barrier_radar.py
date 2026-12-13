#!/usr/bin/env python3
"""
Upgrade 4: High-Barrier Systems/Web3 Radar Filter & 5-Line Sniper Outreach Dossier
(`high_barrier_radar.py`).

Focuses strictly on asymmetric high-barrier opportunities where automated JS/frontend bots fail:
  1. **Zero-Bot Bounty & Audit Filter (`filter_high_barrier_opportunity`)**:
     - Drops frontend/JS/CSS/HTML mass-market tasks.
     - Accepts strictly:
       * `IMMUNEFI`: Rust / Solana / Anchor / C / C++ / Go with reward `>= $10,000`
       * `CANTINA` / `SHERLOCK` / `CODE4RENA`: pool `>= $25,000` (bonus priority for Rust/Solana)
       * `OSS_BOUNTY` (`ALGORA` / `OPIRE` / `GITHUB`): `lang in {Rust, C, C++, Go}` AND
         `reward >= $300` AND `open_prs == 0`
  2. **5-Line Sniper Outreach Dossier (`build_sniper_outreach_dossier`)**:
     - Replaces blind form submission with a concise 5-line decision-maker dossier (`0600`):
       CTO / Head of Security target, public GitHub stack, 1 concrete technical observation,
       and a direct pitch angle linking to `BastionLab v1.0.0`.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DOSSIER_DIR = WORKSPACE / "research" / "sniper_dossiers"

HIGH_BARRIER_LANGS = frozenset({"rust", "solana", "anchor", "c", "c++", "cpp", "go", "ebpf"})
LOW_BARRIER_DROPPED_LANGS = frozenset({"javascript", "typescript", "html", "css", "scss", "vue", "react", "frontend"})
CONTEST_PLATFORMS = frozenset({"cantina", "sherlock", "code4rena"})
OSS_PLATFORMS = frozenset({"algora", "opire", "github", "polar"})


def filter_high_barrier_opportunity(opp: dict[str, Any]) -> dict[str, Any]:
    """Deterministically screen bounties & audits for high technical barrier and zero bot crowding."""
    platform = str(opp.get("platform") or "").strip().lower()
    lang_raw = str(opp.get("language") or "").strip().lower()
    tags = {str(t).strip().lower() for t in (opp.get("tags") or [])}
    reward_usd = float(opp.get("reward_usd") or 0.0)
    open_prs = int(opp.get("open_prs") or 0)

    is_high_lang = (lang_raw in HIGH_BARRIER_LANGS) or bool(tags & HIGH_BARRIER_LANGS)
    is_low_lang = (lang_raw in LOW_BARRIER_DROPPED_LANGS) and not is_high_lang

    if is_low_lang:
        return {"accepted": False, "priority": 0, "reason": f"dropped_low_barrier_stack:{lang_raw}"}

    if platform == "immunefi":
        if not is_high_lang:
            return {"accepted": False, "priority": 0, "reason": f"immunefi_non_systems_stack:{lang_raw or 'unknown'}"}
        if reward_usd < 10_000.0:
            return {"accepted": False, "priority": 0, "reason": f"immunefi_reward_below_10k:{reward_usd:.0f}"}
        prio = 95 if ("solana" in tags or "anchor" in tags or lang_raw in ("rust", "solana", "anchor")) else 88
        return {"accepted": True, "priority": prio, "channel": "IMMUNEFI", "reason": "high_barrier_immunefi_match"}

    if platform in CONTEST_PLATFORMS:
        if reward_usd < 25_000.0:
            return {"accepted": False, "priority": 0, "reason": f"contest_pool_below_25k:{reward_usd:.0f}"}
        is_rust_solana = is_high_lang or bool(tags & {"solana", "anchor", "rust", "cosmos", "substrate"})
        prio = 94 if is_rust_solana else 78
        return {
            "accepted": True,
            "priority": prio,
            "channel": platform.upper(),
            "reason": "rust_solana_contest_priority" if is_rust_solana else "high_pool_contest_match",
        }

    if platform in OSS_PLATFORMS:
        if not is_high_lang:
            return {"accepted": False, "priority": 0, "reason": f"oss_non_systems_stack:{lang_raw or 'unknown'}"}
        if reward_usd < 300.0:
            return {"accepted": False, "priority": 0, "reason": f"oss_reward_below_300:{reward_usd:.0f}"}
        if open_prs > 0:
            return {"accepted": False, "priority": 0, "reason": f"oss_crowded_open_prs:{open_prs}"}
        prio = 86 if reward_usd >= 750.0 else 80
        return {"accepted": True, "priority": prio, "channel": "OSS_BOUNTY", "reason": "zero_competition_systems_bounty"}

    return {"accepted": False, "priority": 0, "reason": f"unsupported_platform:{platform or 'empty'}"}


def build_sniper_outreach_dossier(
    *,
    company: str,
    role_or_event: str,
    decision_maker: str,
    github_stack: list[str],
    technical_detail: str,
    portfolio_links: tuple[str, ...] = ("https://github.com/m4rba4s/BastionLab",),
    age_hours: float = 1.0,
    persist_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Build a strict 5-line GDPR-minimized Sniper Outreach Dossier (0600).
    Stores ONLY company, role/title, and public repository technical context (no personal EU PII).
    """
    dm_clean = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[ROLE_CONTACT_OMITTED_GDPR]", decision_maker.strip())
    dm_clean = re.sub(r"\+?\d[\d\s\-()]{7,}\d", "[PHONE_OMITTED_GDPR]", dm_clean)
    stack_str = ", ".join(str(s).strip() for s in github_stack[:6] if str(s).strip()) or "Rust / Systems / AppSec"
    links_str = " | ".join(portfolio_links[:2])
    lines = [
        f"1. Target: {company.strip()} — {role_or_event.strip()} (freshness: {age_hours:.1f}h)",
        f"2. Target Role (GDPR-minimized, no personal PII): {dm_clean}",
        f"3. Public GitHub Stack: {stack_str}",
        f"4. Specific Technical Hook: {technical_detail.strip()[:180]}",
        f"5. 3-Min Direct Pitch Angle: Offer focused systems/AI-agent security review or staff impact backed by {links_str}",
    ]
    dossier_text = "\n".join(lines) + "\n"

    saved_path = ""
    if persist_dir is not None:
        persist_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(persist_dir, 0o700)
        slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", company).strip("_").lower()[:36] or "target"
        out = persist_dir / f"sniper_{slug}_{int(time.time())}.txt"
        fd, tmp = tempfile.mkstemp(dir=str(persist_dir), prefix=".snp_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(dossier_text)
            os.chmod(tmp, 0o600)
            os.replace(tmp, out)
            saved_path = str(out)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    return {
        "company": company,
        "line_count": len(lines),
        "fresh_priority": age_hours <= 3.0,
        "dossier_text": dossier_text,
        "saved_path": saved_path,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="High-Barrier Systems/Web3 Radar & 5-Line Sniper Dossier")
    sub = ap.add_subparsers(dest="cmd")

    p_f = sub.add_parser("filter", help="Filter a JSON list of opportunities by high-barrier criteria")
    p_f.add_argument("input_json")

    p_d = sub.add_parser("dossier", help="Generate a 5-line direct CTO/CISO outreach dossier (0600)")
    p_d.add_argument("--company", required=True)
    p_d.add_argument("--event", required=True)
    p_d.add_argument("--dm", required=True)
    p_d.add_argument("--stack", default="Rust,Go,Kubernetes")
    p_d.add_argument("--hook", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "filter":
        items = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
        out = [dict(it, **filter_high_barrier_opportunity(it)) for it in items]
        accepted = sorted([x for x in out if x["accepted"]], key=lambda x: x["priority"], reverse=True)
        print(json.dumps({"total": len(out), "accepted": len(accepted), "items": accepted}, indent=2))
        return 0

    if args.cmd == "dossier":
        res = build_sniper_outreach_dossier(
            company=args.company,
            role_or_event=args.event,
            decision_maker=args.dm,
            github_stack=[s.strip() for s in args.stack.split(",") if s.strip()],
            technical_detail=args.hook,
            persist_dir=DOSSIER_DIR,
        )
        print(res["dossier_text"])
        return 0

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
