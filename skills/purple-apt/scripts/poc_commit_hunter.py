#!/usr/bin/env python3
"""
Upgrade 1: PoC-Only Verification Gate & Fresh Commit-Diff Hunter (`poc_commit_hunter.py`).

Money-first security verification workflow (0 LLM tokens on filtering & gating):
  1. **Commit-Diff Hunter (`hunt_commit_diffs` / `analyze_unified_diff`)**:
     Instead of scanning exhausted legacy codebases, inspects ONLY fresh commits/PR diffs
     on high-value Rust/Solana/Anchor/C/C++/Go/Solidity repositories + 1-hop callee symbols,
     flagging newly introduced or modified high-impact sinks (`unsafe`, `invoke`/`invoke_signed`,
     raw `AccountInfo`, `delegatecall`, `.call{value:`, `memcpy`/`strcpy`, auth/accounting logic).
  2. **PoC-Only Alert Gate (`verify_poc_in_sandbox`)**:
     Hard invariant: **NO WORKING PoC -> NO TELEGRAM ALERT.**
     Executes the candidate reproduction test (`cargo test`, `forge test`, `anchor test`, `pytest`)
     inside the isolated Fedora worker (`bounty-builder-sandbox`) or an injectable sandbox runner,
     requiring concrete reproduction evidence (`poc_verified=True`, `stdout_sha256`, `repro_cmd`)
     before emitting an operator alert or persisting a `L2_VERIFIED_BUILD` evidence link.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
TRIAGE_DIR = WORKSPACE / "research" / "poc_triage"

for _p in (
    WORKSPACE / "skills" / "synapse-insight" / "scripts",
    WORKSPACE / "skills" / "bounty-worker" / "scripts",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

try:
    from dedup_engine import DedupEngine
except Exception:
    DedupEngine = None  # type: ignore[assignment]

_TARGET_EXTS = frozenset({".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".go", ".sol", ".py"})

# High-value freshly-modified sink signatures (Rust/Anchor, C/C++, Solidity, Go)
_DIFF_SINK_PATTERNS: tuple[tuple[str, str, tuple[str, ...], re.Pattern[str]], ...] = (
    ("RUST_UNSAFE_BLOCK", "HIGH", (".rs",), re.compile(r"\bunsafe\s*\{|\bstd::mem::transmute\b|\bfrom_raw_parts(?:_mut)?\s*\(")),
    ("SOLANA_CPI_OR_ACCOUNTINFO", "CRITICAL", (".rs",), re.compile(r"\binvoke(?:_signed)?\s*\(|\bAccountInfo\s*<|try_borrow_mut_lamports")),
    ("SOLANA_ARITHMETIC_UNCHECKED", "HIGH", (".rs",), re.compile(r"\b(?:wrapping_sub|wrapping_add|unchecked_sub|as\s+u64)\b")),
    ("C_MEMORY_BOUNDS_SINK", "CRITICAL", (".c", ".cc", ".cpp", ".h", ".hpp"), re.compile(r"\b(memcpy|memmove|strcpy|strcat|sprintf|gets|alloca)\s*\(")),
    ("SOL_REENTRANCY_OR_DELEGATECALL", "CRITICAL", (".sol",), re.compile(r"\.call\s*\{\s*value\s*:|\.delegatecall\s*\(|\bselfdestruct\s*\(")),
    ("SOL_ORACLE_OR_ECRECOVER", "HIGH", (".sol",), re.compile(r"\.slot0\s*\(\s*\)|\becrecover\s*\(|\btx\.origin\b")),
    ("GO_UNSAFE_OR_TLS_BYPASS", "HIGH", (".go",), re.compile(r"\bunsafe\.Pointer\b|\bInsecureSkipVerify\s*:\s*true\b")),
)

_CALL_IDENT_RX = re.compile(r"\b([a-zA-Z_][a-zA-Z0-9_]{2,48})\s*\(")
_CALL_IGNORE = frozenset({
    "if", "for", "while", "match", "return", "require", "assert", "println", "format",
    "vec", "len", "Some", "None", "Ok", "Err", "sizeof", "typeof", "switch", "catch",
})

# Allowed non-shell PoC test runners inside isolated worker
_ALLOWED_POC_RUNNERS = frozenset({"cargo", "forge", "anchor", "pytest", "python3", "go"})

# Markers indicating a vulnerability / invariant-breaking PoC actually triggered
_INVARIANT_FAIL_MARKERS = (
    "assertion failed",
    "invariant",
    "panicked at",
    "revert",
    "[fail",
    "addresssanitizer",
    "heap-buffer-overflow",
    "use-after-free",
    "segmentation fault",
    "poc_confirmed",
    "exploit_succeeded",
    "drained",
)


def analyze_unified_diff(diff_text: str, *, commit_sha: str = "HEAD") -> dict[str, Any]:
    """
    Zero-token diff-only sink scanner + 1-hop callee extractor.
    Inspects strictly added/modified lines in a commit or PR diff.
    """
    cur_file = ""
    cur_line = 0
    hits: list[dict[str, Any]] = []
    one_hop_callees: set[str] = set()
    files_changed: set[str] = set()

    for raw in (diff_text or "").splitlines():
        if raw.startswith("+++ "):
            p = raw[4:].strip().split("\t", 1)[0]
            cur_file = p[2:] if p.startswith("b/") else p
            if cur_file and cur_file != "/dev/null":
                files_changed.add(cur_file)
            continue
        if raw.startswith("@@ "):
            m = re.search(r"\+(\d+)", raw)
            cur_line = int(m.group(1)) if m else 1
            continue
        if not cur_file or cur_file == "/dev/null":
            continue
        ext = Path(cur_file).suffix.lower()
        if raw.startswith("+") and not raw.startswith("+++"):
            code_line = raw[1:]
            stripped = code_line.strip()
            if ext in _TARGET_EXTS and stripped and not stripped.startswith(("//", "#", "/*", "*")):
                for rule_id, sev, exts, rx in _DIFF_SINK_PATTERNS:
                    if ext in exts and rx.search(code_line):
                        for cm in _CALL_IDENT_RX.finditer(code_line):
                            ident = cm.group(1)
                            if ident not in _CALL_IGNORE:
                                one_hop_callees.add(ident)
                        hits.append({
                            "commit_sha": commit_sha,
                            "rule_id": rule_id,
                            "severity": sev,
                            "file": cur_file,
                            "line": cur_line,
                            "snippet": stripped[:180],
                        })
            cur_line += 1
        elif not raw.startswith("-"):
            cur_line += 1

    return {
        "commit_sha": commit_sha,
        "files_changed": len(files_changed),
        "sink_hit_count": len(hits),
        "hits": hits,
        "one_hop_callees": sorted(one_hop_callees)[:25],
    }


def hunt_local_repo_commits(repo_path: str | Path, *, max_commits: int = 10) -> dict[str, Any]:
    """Scan the latest `max_commits` fresh diffs of a local Git repository (0 LLM tokens)."""
    root = Path(repo_path).resolve()
    if not (root / ".git").exists():
        raise ValueError(f"Not a git repository: {root}")
    log_res = subprocess.run(
        ["git", "-C", str(root), "log", f"-n{max(1, min(50, int(max_commits)))}", "--pretty=format:%H|%s"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if log_res.returncode != 0:
        raise RuntimeError(f"git log failed: {log_res.stderr[:200]}")

    commits_scanned = 0
    flagged_commits: list[dict[str, Any]] = []
    for line in log_res.stdout.splitlines():
        if "|" not in line:
            continue
        sha, subject = line.split("|", 1)
        commits_scanned += 1
        diff_res = subprocess.run(
            ["git", "-C", str(root), "show", "--unified=1", "--format=", sha],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if diff_res.returncode != 0:
            continue
        analysis = analyze_unified_diff(diff_res.stdout, commit_sha=sha[:12])
        if analysis["sink_hit_count"] > 0:
            analysis["subject"] = subject.strip()[:120]
            flagged_commits.append(analysis)

    return {
        "repo": root.name,
        "commits_scanned": commits_scanned,
        "flagged_commit_count": len(flagged_commits),
        "flagged_commits": flagged_commits,
    }


def verify_poc_in_sandbox(
    *,
    hypothesis: str,
    repro_cmd: list[str],
    workspace_id: str = "",
    expect_failure_mode: str = "invariant_break",
    exec_fn: Callable[[list[str], str], dict[str, Any]] | None = None,
    triage_dir: Path | None = None,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """
    Fail-closed PoC-Only Alert Gate:
      - Requires `repro_cmd[0]` in allowlisted runners (`cargo`, `forge`, `anchor`, `pytest`, `python3`, `go`).
      - `expect_failure_mode="invariant_break"` (default): PoC is verified ONLY if execution
        returns non-zero AND stdout/stderr exhibits a concrete invariant/crash/assertion marker.
      - `expect_failure_mode="exit_zero_proof"`: PoC test asserts exploitability and exits 0 with proof output.
      - NEVER sets `alert_allowed=True` without deterministic sandbox verification!
    """
    if not repro_cmd or not isinstance(repro_cmd, list):
        return {"poc_verified": False, "alert_allowed": False, "reason": "empty_repro_cmd"}
    binary = Path(str(repro_cmd[0])).name
    if binary not in _ALLOWED_POC_RUNNERS:
        return {
            "poc_verified": False,
            "alert_allowed": False,
            "reason": f"disallowed_poc_runner:{binary}",
        }

    if exec_fn is None:
        return {
            "poc_verified": False,
            "alert_allowed": False,
            "reason": "no_isolated_sandbox_executor_provided",
        }

    t0 = time.monotonic()
    res = exec_fn(repro_cmd, workspace_id)
    duration_ms = int((time.monotonic() - t0) * 1000)

    exit_code = int(res.get("exit_code", -1))
    stdout = str(res.get("stdout") or "")
    stderr = str(res.get("stderr") or "")
    combined = f"{stdout}\n{stderr}"
    comb_low = combined.lower()
    compiled_ok = "error[e" not in comb_low and "syntaxerror" not in comb_low and "cannot find" not in comb_low

    if expect_failure_mode == "exit_zero_proof":
        poc_verified = (exit_code == 0) and bool(combined.strip())
    else:
        has_marker = any(m in comb_low for m in _INVARIANT_FAIL_MARKERS)
        poc_verified = compiled_ok and (exit_code != 0) and has_marker

    ev_hash = hashlib.sha256(
        f"{hypothesis}|{' '.join(repro_cmd)}|{exit_code}|{combined[:4000]}".encode("utf-8", errors="ignore")
    ).hexdigest()[:24]
    evidence_ref = f"poc_sha256:{ev_hash}"

    report_path = ""
    if poc_verified:
        out_dir = triage_dir or TRIAGE_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(out_dir, 0o700)
        p = out_dir / f"poc_verified_{ev_hash[:12]}.md"
        md = (
            f"# Verified Sandbox PoC Report (`{evidence_ref}`)\n\n"
            f"- **Hypothesis**: {hypothesis}\n"
            f"- **Command**: `{' '.join(repro_cmd)}`\n"
            f"- **Exit Code**: `{exit_code}` | **Duration**: `{duration_ms} ms`\n\n"
            f"## Deterministic Sandbox Output\n```text\n{combined[:3000]}\n```\n"
        )
        fd, tmp = tempfile.mkstemp(dir=str(out_dir), prefix=".poc_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(md)
            os.chmod(tmp, 0o600)
            os.replace(tmp, p)
            report_path = str(p)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

        if DedupEngine is not None and db_path is not None:
            eng = None
            try:
                eng = DedupEngine(db_path=db_path, use_redis=False)
                hyp = eng.propose_hypothesis(hypothesis, trust_tier="sandbox_proven")
                eng.attach_evidence(
                    hyp["id"],
                    artifact_kind="sandbox_exit_code",
                    artifact_ref=evidence_ref,
                    summary=f"PoC verified in sandbox (exit={exit_code}, cmd={' '.join(repro_cmd)[:80]})",
                    trust_tier="sandbox_proven",
                )
                eng.transition_hypothesis(hyp["id"], "tested")
                eng.transition_hypothesis(hyp["id"], "verified")
            except Exception:
                pass
            finally:
                if eng is not None:
                    eng.close()

    return {
        "poc_verified": poc_verified,
        "alert_allowed": poc_verified,
        "hypothesis": hypothesis,
        "repro_cmd": repro_cmd,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "evidence_ref": evidence_ref,
        "report_path": report_path,
        "reason": "poc_verified_in_sandbox" if poc_verified else (
            "compilation_or_syntax_error" if not compiled_ok else "no_reproducible_invariant_break"
        ),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="PoC-Only Verification Gate & Fresh Commit-Diff Hunter")
    sub = ap.add_subparsers(dest="cmd")
    p_h = sub.add_parser("hunt", help="Scan latest commits in a local git repo for fresh high-risk sinks")
    p_h.add_argument("repo_path")
    p_h.add_argument("--commits", type=int, default=10)
    p_h.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    if args.cmd == "hunt":
        rep = hunt_local_repo_commits(args.repo_path, max_commits=args.commits)
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(
                f"🎯 [COMMIT-DIFF HUNTER] `{rep['repo']}`: scanned `{rep['commits_scanned']}` commits -> "
                f"`{rep['flagged_commit_count']}` commit(s) touching high-risk sinks"
            )
            for c in rep["flagged_commits"][:8]:
                print(f"  • {c['commit_sha']} ({c['sink_hit_count']} hits) — {c.get('subject', '')}")
        return 0
    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
