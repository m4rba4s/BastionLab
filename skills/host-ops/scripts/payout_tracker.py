#!/usr/bin/env python3
"""
Read-Only Bounty Payout & Crypto L2 Watch-Only Tracker (`payout_tracker.py`).

OpSec Design (Zero-Key Exposure):
  - NEVER stores or accesses private keys, seed phrases, or Stripe payout secrets.
  - Tracks ONLY public read-only data:
      1. GitHub PR merge status for all submitted bounties (`submitted_bounties.json` + live `m4rba4s` PRs)
         -> alerts immediately via Telegram when a bounty PR is MERGED (`PAYOUT ELIGIBLE!`).
      2. Optional watch-only EVM L2 balances (Base & Arbitrum ETH + USDC) via public JSON-RPC
         when `WATCH_EVM_ADDRESS=0x...` is configured in `.secrets.env` or environment
         -> alerts immediately on any incoming deposit delta!
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
SECRETS_FILE = WORKSPACE / ".secrets.env"
SUBMITTED_JSON = WORKSPACE / "income" / "submitted_bounties.json"
STATE_FILE = WORKSPACE / "memory" / "payout_tracker_state.json"

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
try:
    from send_tg_file import send_telegram_text
except Exception:
    send_telegram_text = None

# Public read-only L2 RPC endpoints & canonical stablecoin contracts (6 decimals)
EVM_CHAINS = (
    (
        "Base",
        "https://mainnet.base.org",
        "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",  # USDC
        "",  # no canonical native USDT on Base
    ),
    (
        "Arbitrum",
        "https://arb1.arbitrum.io/rpc",
        "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",  # USDC
        "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",  # USDT (Arbitrum One)
    ),
)
_EVM_ADDR_RX = re.compile(r"^0x[a-fA-F0-9]{40}$")


def _get_secret(key: str) -> str:
    v = os.environ.get(key, "").strip()
    if v:
        return v
    if SECRETS_FILE.is_file():
        for line in SECRETS_FILE.read_text(encoding="utf-8").splitlines():
            if line.startswith(f"{key}="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    return ""


def _rpc_call(rpc_url: str, method: str, params: list[Any], timeout: int = 8) -> Any:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "Jenny-PayoutWatch/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", "ignore"))
        return data.get("result")


def check_evm_watch_balances(address: str) -> dict[str, dict[str, float]]:
    """Read-only ETH, USDC and USDT balance check on Base and Arbitrum (zero private keys!)."""
    if not _EVM_ADDR_RX.fullmatch(address or ""):
        return {}
    padded = address.lower().replace("0x", "").rjust(64, "0")
    bal_call_data = "0x70a08231" + padded  # ERC20 balanceOf(address)
    out: dict[str, dict[str, float]] = {}
    for chain, rpc, usdc_addr, usdt_addr in EVM_CHAINS:
        try:
            eth_hex = _rpc_call(rpc, "eth_getBalance", [address, "latest"])
            eth_val = int(eth_hex, 16) / 1e18 if isinstance(eth_hex, str) and eth_hex.startswith("0x") else 0.0
            usdc_hex = _rpc_call(rpc, "eth_call", [{"to": usdc_addr, "data": bal_call_data}, "latest"])
            usdc_val = int(usdc_hex, 16) / 1e6 if isinstance(usdc_hex, str) and usdc_hex.startswith("0x") else 0.0
            usdt_val = 0.0
            if usdt_addr:
                usdt_hex = _rpc_call(rpc, "eth_call", [{"to": usdt_addr, "data": bal_call_data}, "latest"])
                usdt_val = int(usdt_hex, 16) / 1e6 if isinstance(usdt_hex, str) and usdt_hex.startswith("0x") else 0.0
            out[chain] = {"eth": round(eth_val, 6), "usdc": round(usdc_val, 2), "usdt": round(usdt_val, 2)}
        except Exception:
            out[chain] = {"eth": -1.0, "usdc": -1.0, "usdt": -1.0}
    return out


def check_github_bounty_prs() -> dict[str, Any]:
    """Inspect submitted bounty PRs + live author PRs to detect newly merged (payout-ready) PRs."""
    tok = _get_secret("GITHUB_TOKEN")
    headers = {"User-Agent": "Jenny-PayoutWatch/1.0", "Accept": "application/vnd.github+json"}
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    submitted = []
    if SUBMITTED_JSON.is_file():
        try:
            submitted = json.loads(SUBMITTED_JSON.read_text(encoding="utf-8"))
        except Exception:
            submitted = []

    pr_statuses: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for row in submitted if isinstance(submitted, list) else []:
        pr_url = str(row.get("pr_url") or "")
        m = re.search(r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/pull/(\d+)", pr_url)
        if not m or pr_url in seen_urls:
            continue
        seen_urls.add(pr_url)
        repo, num = m.group(1), m.group(2)
        try:
            req = urllib.request.Request(f"https://api.github.com/repos/{repo}/pulls/{num}", headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                pr = json.loads(resp.read().decode("utf-8", "ignore"))
            pr_statuses.append({
                "id": row.get("id", f"{repo}#{num}"),
                "repo": repo,
                "pr_number": int(num),
                "usd": int(row.get("usd") or 0),
                "state": pr.get("state", "unknown"),
                "merged": bool(pr.get("merged")),
                "url": pr_url,
                "title": str(pr.get("title") or row.get("title") or "")[:75],
            })
        except Exception:
            continue

    # Also catch any live PRs authored by m4rba4s not yet in submitted_bounties.json
    if tok:
        try:
            q = urllib.parse.quote("is:pr author:m4rba4s")
            req = urllib.request.Request(
                f"https://api.github.com/search/issues?q={q}&sort=updated&per_page=10",
                headers=headers,
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                items = json.loads(resp.read().decode("utf-8", "ignore")).get("items") or []
            for it in items:
                url = str(it.get("html_url") or "")
                if url in seen_urls or "BastionLab" in url:
                    continue
                seen_urls.add(url)
                repo = str(it.get("repository_url") or "").split("/repos/")[-1]
                merged = bool((it.get("pull_request") or {}).get("merged_at"))
                pr_statuses.append({
                    "id": f"{repo}#{it.get('number')}",
                    "repo": repo,
                    "pr_number": int(it.get("number") or 0),
                    "usd": 0,
                    "state": it.get("state", "open"),
                    "merged": merged,
                    "url": url,
                    "title": str(it.get("title") or "")[:75],
                })
        except Exception:
            pass

    merged_prs = [p for p in pr_statuses if p["merged"]]
    open_prs = [p for p in pr_statuses if not p["merged"] and p["state"] == "open"]
    return {
        "total_tracked": len(pr_statuses),
        "merged_count": len(merged_prs),
        "open_count": len(open_prs),
        "potential_open_usd": sum(p["usd"] for p in open_prs),
        "merged_usd": sum(p["usd"] for p in merged_prs),
        "prs": pr_statuses,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only Bounty Payout & L2 Watch-Only Tracker")
    ap.add_argument("--notify-tg", action="store_true", help="Send Telegram alert if new merge or incoming L2 deposit detected")
    ap.add_argument("--force-tg", action="store_true", help="Always send current payout summary to Telegram")
    ns = ap.parse_args()

    prev = {}
    if STATE_FILE.is_file():
        try:
            prev = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            prev = {}

    gh_info = check_github_bounty_prs()
    watch_addr = _get_secret("WATCH_EVM_ADDRESS")
    evm_info = check_evm_watch_balances(watch_addr) if watch_addr else {}

    alerts: list[str] = []
    prev_merged = set(prev.get("merged_urls") or [])
    cur_merged = {p["url"] for p in gh_info["prs"] if p["merged"]}
    newly_merged = cur_merged - prev_merged
    for u in sorted(newly_merged):
        alerts.append(f"🎉 BOUNTY PR СМЕРЖЕН (PAYOUT READY!): {u}")

    prev_evm = prev.get("evm") if isinstance(prev.get("evm"), dict) else {}
    for chain, bals in evm_info.items():
        if bals.get("usdc", -1) >= 0:
            old_usdc = float((prev_evm.get(chain) or {}).get("usdc", bals["usdc"]))
            if bals["usdc"] > old_usdc + 0.01:
                alerts.append(f"💸 ВХОДЯЩИЙ ПЛАТЁЖ [{chain}]: +{bals['usdc'] - old_usdc:.2f} USDC (итого: {bals['usdc']:.2f} USDC)")
        if bals.get("usdt", -1) >= 0:
            old_usdt = float((prev_evm.get(chain) or {}).get("usdt", bals["usdt"]))
            if bals["usdt"] > old_usdt + 0.01:
                alerts.append(f"💸 ВХОДЯЩИЙ ПЛАТЁЖ [{chain}]: +{bals['usdt'] - old_usdt:.2f} USDT (итого: {bals['usdt']:.2f} USDT)")
        if bals.get("eth", -1) >= 0:
            old_eth = float((prev_evm.get(chain) or {}).get("eth", bals["eth"]))
            if bals["eth"] > old_eth + 0.0001:
                alerts.append(f"💸 ВХОДЯЩИЙ ПЛАТЁЖ [{chain}]: +{bals['eth'] - old_eth:.5f} ETH (итого: {bals['eth']:.5f} ETH)")

    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(
        json.dumps(
            {
                "updated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                "merged_urls": sorted(cur_merged),
                "evm": evm_info,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(STATE_FILE, 0o600)

    lines = [
        "💰 **[READ-ONLY PAYOUT & BOUNTY LEDGER]**",
        f"• Открытые PR: `{gh_info['open_count']}` (потенциал: `${gh_info['potential_open_usd']}`) | Смерженные PR: `{gh_info['merged_count']}` (`${gh_info['merged_usd']}`)",
    ]
    for p in gh_info["prs"][:6]:
        st = "✅ MERGED" if p["merged"] else f"🟡 {p['state'].upper()}"
        usd_tag = f" (${p['usd']})" if p["usd"] else ""
        lines.append(f"  - {st}{usd_tag} `{p['repo']}#{p['pr_number']}` — {p['title']}")

    if watch_addr and evm_info:
        short_addr = f"{watch_addr[:6]}...{watch_addr[-4:]}"
        parts = []
        for c, b in evm_info.items():
            if b.get("eth", -1) >= 0:
                if c == "Arbitrum":
                    parts.append(f"{c}: {b['eth']} ETH / {b['usdt']} USDT / {b['usdc']} USDC")
                else:
                    parts.append(f"{c}: {b['eth']} ETH / {b['usdc']} USDC")
        lines.append(f"• Watch-Only L2 (`{short_addr}`): " + (" | ".join(parts) if parts else "RPC unavailable"))
    else:
        lines.append("• Watch-Only L2 Wallet: не подключён *(безопасно добавь публичный `WATCH_EVM_ADDRESS=0x...` в `.secrets.env` — без приватных ключей!)*")

    if alerts:
        lines.append("\n🚨 **НОВЫЕ СОБЫТИЯ:**\n" + "\n".join(alerts))

    report = "\n".join(lines)
    print(report)

    if send_telegram_text is not None and (ns.force_tg or (ns.notify_tg and alerts)):
        send_telegram_text(
            report,
            buttons=[[("🔍 Инбокс PR", "/bounty inbox"), ("💰 Свежие баунти", "/bounty code")]],
            mirror_source="payout_tracker",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
