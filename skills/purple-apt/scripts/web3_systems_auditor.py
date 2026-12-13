#!/usr/bin/env python3
"""
Authorized Red/Audit High-Signal Static & Invariant Scanner (`web3_systems_auditor.py`).

Covers both High-Payout Web3 Targets (Solidity + Solana/Anchor Rust) and Low-Level Systems/Web
(Rust, C/C++, Go, Python, TypeScript) with strict test/mock/comment false-positive filtering.
Defensive & authorized code-audit analysis only — never generates exploit payloads.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({
    ".git", "node_modules", "target", "vendor", "dist", "build", "out", "cache",
    "__pycache__", ".venv", "venv", "test", "tests", "__tests__", "mocks", "mock",
    "audits", "lib", "forge-std", "openzeppelin-contracts",
})

# (rule_id, severity, cwe, mitre_id, extensions, regex, description, remediation)
AUDIT_RULES: tuple[tuple[str, str, str, str, tuple[str, ...], re.Pattern[str], str, str], ...] = (
    (
        "SOL_REENTRANCY_CALL_VALUE",
        "CRITICAL",
        "CWE-841",
        "T1190",
        (".sol",),
        re.compile(r"\.call\s*\{\s*value\s*:", re.IGNORECASE),
        "External ETH/native value transfer via low-level `.call{value: ...}` — verify Checks-Effects-Interactions and `nonReentrant` guard.",
        "Update all state/balances BEFORE the external `.call{value:...}` and apply OpenZeppelin `ReentrancyGuard`.",
    ),
    (
        "SOL_DELEGATECALL_UNTRUSTED",
        "CRITICAL",
        "CWE-829",
        "T1190",
        (".sol",),
        re.compile(r"\.delegatecall\s*\("),
        "Low-level `delegatecall` executes target code in caller's storage context — storage collision or arbitrary state takeover risk.",
        "Restrict `delegatecall` target to an immutable/timelocked implementation address and verify EIP-1967 storage slots.",
    ),
    (
        "SOL_TX_ORIGIN_AUTH",
        "HIGH",
        "CWE-346",
        "T1078",
        (".sol",),
        re.compile(r"require\s*\([^;]*\btx\.origin\b"),
        "Authorization check relies on `tx.origin` instead of `msg.sender`.",
        "Replace `tx.origin` with `msg.sender` in all authorization assertions.",
    ),
    (
        "SOL_UNISWAP_SPOT_SLOT0_ORACLE",
        "HIGH",
        "CWE-682",
        "T1565",
        (".sol",),
        re.compile(r"\.slot0\s*\(\s*\)"),
        "Reads Uniswap V3 `.slot0()` spot sqrtPriceX96 — manipulable within a single flash-loan block.",
        "Use a manipulation-resistant TWAP (`observe()`) or Chainlink price feed with staleness bounds.",
    ),
    (
        "SOLANA_RAW_ACCOUNTINFO_SIGNER_GAP",
        "HIGH",
        "CWE-285",
        "T1078",
        (".rs",),
        re.compile(r"pub\s+[a-zA-Z0-9_]+\s*:\s*AccountInfo\s*<"),
        "Raw `AccountInfo<'info>` in Anchor/Solana context — verify explicit `/// CHECK:`, owner, and `is_signer` validation.",
        "Prefer typed `Signer<'info>` / `Account<'info, T>` or enforce explicit `require_keys_eq!(acc.owner, ...)` + `is_signer` checks.",
    ),
    (
        "SOLANA_ARBITRARY_CPI_INVOKE",
        "CRITICAL",
        "CWE-20",
        "T1190",
        (".rs",),
        re.compile(r"\binvoke(?:_signed)?\s*\("),
        "Raw Solana cross-program invocation (`invoke`/`invoke_signed`) — verify target `program_id` is pinned to expected canonical ID.",
        "Use Anchor typed `CpiContext::new(ctx.accounts.token_program.to_account_info(), ...)` with `Program<'info, ...>`.",
    ),
    (
        "SYS_UNSAFE_MEM_SINK",
        "HIGH",
        "CWE-787",
        "T1203",
        (".c", ".cpp", ".cc", ".h"),
        re.compile(r"\b(strcpy|strcat|gets|sprintf|vsprintf)\s*\("),
        "Unbounded C memory/string write sink susceptible to stack/heap buffer overflow.",
        "Replace with bounded `snprintf`, `strlcpy`, or `std::string_view` / length-checked `memcpy`.",
    ),
    (
        "SYS_RUST_UNSAFE_TRANS_PTR",
        "MEDIUM",
        "CWE-119",
        "T1203",
        (".rs",),
        re.compile(r"\bstd::mem::transmute\b|\bfrom_raw_parts(?:_mut)?\s*\("),
        "Unsafe Rust memory invariant boundary (`transmute` / `from_raw_parts`) — verify alignment, lifetime, and non-null preconditions.",
        "Document `// SAFETY:` invariants and validate slice length * element size <= allocation bounds before construction.",
    ),
    (
        "APP_CMD_EXEC_SINK",
        "CRITICAL",
        "CWE-78",
        "T1059.004",
        (".py", ".ts", ".js", ".go"),
        re.compile(r"(subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|child_process\.exec(?:Sync)?\s*\(|os\.system\s*\()"),
        "Shell-interpreted command execution sink — potential OS command injection if user input reaches arguments.",
        "Pass argument arrays (`shell=False` / `execFile`) with strict allowlist validation.",
    ),
    (
        "APP_UNSAFE_DESERIALIZE",
        "CRITICAL",
        "CWE-502",
        "T1059",
        (".py",),
        re.compile(r"\b(?:pickle\.loads?|marshal\.loads?)\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "Unsafe object deserialization sink capable of arbitrary code execution on untrusted payloads.",
        "Use `json.loads`, `yaml.safe_load`, or authenticated schema-validated structures.",
    ),
    (
        "APP_SSRF_FETCH_SINK",
        "HIGH",
        "CWE-918",
        "T1190",
        (".ts", ".js", ".py", ".go"),
        re.compile(r"\b(fetch|requests\.(?:get|post)|urllib\.request\.urlopen|http\.Get)\s*\(\s*(?:req\.|body\.|params\.|query\.|user_?url|target_?url)"),
        "Server-side HTTP request directly consuming request/body parameter — potential SSRF to cloud metadata or internal services.",
        "Validate scheme (`https`), resolve DNS, and block RFC1918/loopback/link-local (`169.254.169.254`) before connecting.",
    ),
    (
        "SOL_UNCHECKED_ERC20_TRANSFER",
        "HIGH",
        "CWE-252",
        "T1565",
        (".sol",),
        re.compile(r"^\s*(?!require\b|assert\b|if\b|bool\b|return\b)(?!.*\bpayable\s*\()[A-Za-z0-9_.\[\]()]+?\.\btransfer(?:From)?\s*\("),
        "Unchecked ERC-20 `transfer`/`transferFrom` return value — tokens like USDT return `false` without reverting on failure.",
        "Use OpenZeppelin `SafeERC20` (`safeTransfer` / `safeTransferFrom`) for all ERC-20 token movements.",
    ),
    (
        "SOL_SIGNATURE_ECRECOVER_RAW",
        "HIGH",
        "CWE-347",
        "T1550",
        (".sol",),
        re.compile(r"\becrecover\s*\("),
        "Direct `ecrecover` precompile call — returns `address(0)` on invalid signatures and permits high-`s` signature malleability.",
        "Use OpenZeppelin `ECDSA.recover` (enforces `s`-bound and reverts on `address(0)`) with EIP-712 `chainid` + `nonce`.",
    ),
    (
        "CI_GH_ACTIONS_EXPR_INJECTION",
        "CRITICAL",
        "CWE-94",
        "T1195.002",
        (".yml", ".yaml"),
        re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|review|commits|head_ref|discussion)\.[A-Za-z0-9_.\[\]]+\s*\}\}"),
        "Untrusted GitHub event field interpolated directly inside workflow YAML — shell/script injection (`PwnRequest`) if inside a `run:` step.",
        "Pass untrusted `github.event.*` values via `env:` variables instead of inline `${{ ... }}` interpolation inside `run:` scripts.",
    ),
    (
        "GO_TLS_INSECURE_SKIP_VERIFY",
        "HIGH",
        "CWE-295",
        "T1557",
        (".go",),
        re.compile(r"\bInsecureSkipVerify\s*:\s*true\b"),
        "TLS certificate verification disabled (`InsecureSkipVerify: true`) — exposes client connections to MITM interception.",
        "Verify server certificates against a pinned `RootCAs` `x509.CertPool` and enforce `MinVersion: tls.VersionTLS12`.",
    ),
)

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _is_comment_line(line: str, ext: str) -> bool:
    s = line.strip()
    if not s:
        return True
    if ext in (".py", ".yml", ".yaml") and s.startswith("#"):
        return True
    if ext in (".sol", ".rs", ".c", ".cpp", ".cc", ".h", ".go", ".ts", ".js") and s.startswith(("//", "/*", "*")):
        return True
    return False


def scan_target(target_path: str | Path, max_findings: int = 30) -> dict[str, Any]:
    root = Path(target_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target not found: {root}")

    files_scanned = 0
    findings: list[dict[str, Any]] = []
    lang_counts: dict[str, int] = {}

    file_iter = [root] if root.is_file() else []
    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_DIRS and (not d.startswith(".") or d == ".github")
            ]
            for fn in filenames:
                file_iter.append(Path(dirpath) / fn)

    supported_exts = {ext for r in AUDIT_RULES for ext in r[4]}
    for fpath in file_iter:
        ext = fpath.suffix.lower()
        if ext not in supported_exts:
            continue
        rel_str = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
        low_rel = rel_str.lower()
        if any(tok in low_rel for tok in (".t.sol", ".test.", "_test.", "spec.", "benchmark", "example", "issue_template")):
            continue
        try:
            if fpath.stat().st_size > 1_500_000:
                continue
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        files_scanned += 1
        lang_counts[ext] = lang_counts.get(ext, 0) + 1
        lines = text.splitlines()

        for line_no, raw_line in enumerate(lines, 1):
            if _is_comment_line(raw_line, ext) or len(raw_line) > 500:
                continue
            for rule_id, sev, cwe, mitre, exts, rx, desc, rem in AUDIT_RULES:
                if ext not in exts:
                    continue
                if rx.search(raw_line):
                    # Extra false-positive guard for Reentrancy if `nonReentrant` is already on enclosing function
                    if rule_id == "SOL_REENTRANCY_CALL_VALUE":
                        ctx_win = "\n".join(lines[max(0, line_no - 25) : line_no]).lower()
                        if "nonreentrant" in ctx_win:
                            continue
                    # For GitHub Actions YAML, ignore harmless `env:` mappings (`FOO: ${{ github.event... }}`)
                    if rule_id == "CI_GH_ACTIONS_EXPR_INJECTION":
                        stripped_yaml = raw_line.strip()
                        if re.match(r"^[A-Z0-9_]+\s*:\s*['\"]?\$\{\{", stripped_yaml):
                            continue
                    findings.append({
                        "rule_id": rule_id,
                        "severity": sev,
                        "cwe": cwe,
                        "mitre": mitre,
                        "file": rel_str,
                        "line": line_no,
                        "snippet": raw_line.strip()[:160],
                        "description": desc,
                        "remediation": rem,
                    })

    findings.sort(key=lambda f: (_SEVERITY_RANK.get(f["severity"], 9), f["file"], f["line"]))
    top_findings = findings[:max_findings]
    sev_summary: dict[str, int] = {}
    for f in findings:
        sev_summary[f["severity"]] = sev_summary.get(f["severity"], 0) + 1

    return {
        "target": root.name,
        "files_scanned": files_scanned,
        "languages": lang_counts,
        "total_findings": len(findings),
        "severity_counts": sev_summary,
        "findings": top_findings,
    }


def format_audit_report(report: dict[str, Any]) -> str:
    sev = report["severity_counts"]
    sev_str = ", ".join(f"{k}:{v}" for k, v in sev.items()) or "0 findings"
    langs = ", ".join(f"{k}({v})" for k, v in sorted(report["languages"].items())) or "none"
    lines = [
        f"🔴 **[RED/AUDIT SAST & WEB3 INVARIANT SCAN | `{report['target']}`]**",
        f"• **Scanned Files**: `{report['files_scanned']}` ({langs})",
        f"• **Total High-Signal Sinks**: `{report['total_findings']}` (`{sev_str}`)",
    ]
    for idx, f in enumerate(report["findings"][:10], 1):
        icon = "🔥" if f["severity"] == "CRITICAL" else ("⚠️" if f["severity"] == "HIGH" else "🔸")
        lines.append(
            f"\n{idx}. {icon} **[{f['severity']} | {f['rule_id']} | {f['cwe']} | {f['mitre']}]** `{f['file']}:{f['line']}`\n"
            f"   • Code: `{f['snippet']}`\n"
            f"   • Risk: {f['description']}\n"
            f"   • Fix: {f['remediation']}"
        )
    if not report["findings"]:
        lines.append("\n✅ Высокосигнальных известных стоков по базовым правилам не обнаружено — переходи к ручному/LLM анализу бизнес-логики.")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Authorized Web3 & Systems Security Auditor")
    ap.add_argument("path", help="Local directory or file to scan")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--limit", type=int, default=20)
    ns = ap.parse_args()

    rep = scan_target(ns.path, max_findings=ns.limit)
    if ns.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(format_audit_report(rep))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
