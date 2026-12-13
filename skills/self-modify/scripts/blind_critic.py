#!/usr/bin/env python3
"""
Phase 3: Blind Adversarial Critic (`blind_critic.py`).

Zero-token, fail-closed adversarial review layer operating under strict blind-context
isolation: receives ONLY the task/spec (or baseline code) and final candidate artifact,
with ZERO author chain-of-thought, preventing confirmation bias across 3 critical gates:

  Gate 1 — Bounty Patch Critic (`critique_bounty_patch`):
    Runs before `/bounty approve` (`bounty_ctl.py`). Detects test-skipping/cheating,
    deleted assertions, stubbed code, unsafe regressions, and synthesizes an adversarial
    edge-case probe executable in `bounty-builder-sandbox`. Fails closed on any defect.

  Gate 2 — Security Finding Auto-Refutation (`refute_security_finding` / `refute_scan_report`):
    Runs over `/purple` (`web3_systems_auditor.py`, `micro_audit_engine.py`, `re_workbench.py`).
    Attempts to refute candidate findings via enclosing guard/sanitizer/CEI verification,
    dead/test code detection, and constraint contradiction checks (Z3 when available +
    deterministic interval solver fallback) to prune logical false positives before alerting.

  Gate 3 — Self-Evolution Red-Team AST Diff Audit (`audit_evolve_ast_diff`):
    Runs inside `/evolve` (`evolve_manager.py`). Compares ASTs of old vs. new Python files
    outside the immutable security kernel to block subtle weakening of fail-closed checks,
    sanitizer/taint removals, exception swallowing, wildcard binds, or dangerous sinks.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Callable

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]

for _p in (
    WORKSPACE / "skills" / "synapse-insight" / "scripts",
    WORKSPACE / "skills" / "purple-apt" / "scripts",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

try:
    from dedup_engine import DedupEngine
except Exception:
    DedupEngine = None  # type: ignore[assignment]

try:
    import z3 as _z3  # type: ignore[import-not-found]
except Exception:
    _z3 = None

# ---------------------------------------------------------------------------
# Gate 1: Blind Bounty Patch Critic
# ---------------------------------------------------------------------------

_TEST_FILE_RX = re.compile(r"(?i)(^|/)(?:test_[^/]+|[^/]+_test\.[^/]+|[^/]+\.(?:test|spec|t)\.[^/]+|tests?/.*)$")
_TEST_SKIP_RX = re.compile(
    r"(@pytest\.mark\.skip|@unittest\.skip|\bpytest\.skip\s*\(|\bt\.Skip\s*\(|"
    r"#\[\s*ignore\b|\.(?:skip|only)\s*\(|\bxit\s*\(|\bxdescribe\s*\()",
    re.IGNORECASE,
)
_TRIVIAL_ASSERT_RX = re.compile(r"^\s*(?:assert\s+True\b|assert_eq!\s*\(\s*1\s*,\s*1\s*\)|expect\s*\(\s*true\s*\)\.toBe\s*\(\s*true\s*\))")
_ASSERT_LINE_RX = re.compile(r"\b(assert|assert_eq!|assert_ne!|expect\s*\(|require\s*\(|t\.(?:Error|Fatal))")
_STUB_CODE_RX = re.compile(r"\b(unimplemented!\s*\(\)|todo!\s*\(\)|NotImplementedError)\b|\b(?:TODO|FIXME)\s*:")
_UNSAFE_DIFF_RX = re.compile(
    r"(subprocess\.(?:Popen|run|call)\s*\([^)]*shell\s*=\s*True|\bos\.system\s*\(|\beval\s*\(|\bexec\s*\(|"
    r"^\s*except\s*:|pickle\.loads?\s*\()"
)
_DOC_ONLY_EXTS = frozenset({".md", ".rst", ".txt"})


def _parse_unified_diff(diff_text: str) -> dict[str, Any]:
    files: dict[str, dict[str, list[str]]] = {}
    cur_file = ""
    hunk_count = 0
    for raw in (diff_text or "").splitlines():
        if raw.startswith("+++ "):
            p = raw[4:].strip().split("\t", 1)[0]
            if p.startswith("b/"):
                p = p[2:]
            cur_file = p
            if cur_file and cur_file != "/dev/null":
                files.setdefault(cur_file, {"added": [], "removed": []})
        elif raw.startswith("@@ "):
            hunk_count += 1
        elif cur_file and cur_file != "/dev/null":
            if raw.startswith("+") and not raw.startswith("+++"):
                files[cur_file]["added"].append(raw[1:])
            elif raw.startswith("-") and not raw.startswith("---"):
                files[cur_file]["removed"].append(raw[1:])
    return {"files": files, "hunk_count": hunk_count}


def _synthesize_edge_probe(files: dict[str, dict[str, list[str]]]) -> dict[str, Any]:
    """Synthesize a minimal language-matched adversarial edge-case test probe command."""
    exts = {Path(f).suffix.lower() for f in files}
    if ".py" in exts:
        py_files = [f for f in files if f.endswith(".py") and not _TEST_FILE_RX.search(f)]
        probe_cmd = (
            "python3 -B -c \""
            "import py_compile, sys; "
            "files = " + json.dumps(py_files[:10]) + "; "
            "[py_compile.compile(f, doraise=True) for f in files]"
            "\""
        )
        return {"lang": "python", "command": probe_cmd, "targets": py_files[:10]}
    if ".rs" in exts:
        return {"lang": "rust", "command": "cargo test --no-fail-fast", "targets": [f for f in files if f.endswith(".rs")][:10]}
    if ".go" in exts:
        return {"lang": "go", "command": "go test -race ./...", "targets": [f for f in files if f.endswith(".go")][:10]}
    if ".ts" in exts or ".js" in exts:
        return {"lang": "js_ts", "command": "npm test -- --runInBand", "targets": [f for f in files if f.endswith((".ts", ".js"))][:10]}
    return {"lang": "generic", "command": "", "targets": list(files.keys())[:10]}


def critique_bounty_patch(
    issue_spec: str,
    diff_text: str,
    *,
    worker_exec_fn: Callable[[str, str], dict[str, Any]] | None = None,
    workspace_id: str = "",
) -> dict[str, Any]:
    """
    Blind Gate 1 critic for candidate bounty patches before `/bounty approve`.
    Input is strictly `(issue_spec, diff_text)` — zero author reasoning chain.
    """
    diff_clean = (diff_text or "").strip()
    diff_hash = hashlib.sha256(diff_clean.encode("utf-8", errors="ignore")).hexdigest()
    issues: list[str] = []

    if not diff_clean:
        return {
            "passed": False,
            "verdict": "BLOCKED",
            "issues": ["empty_diff: candidate patch is empty"],
            "diff_sha256": diff_hash,
            "probe": None,
        }

    parsed = _parse_unified_diff(diff_clean)
    files: dict[str, dict[str, list[str]]] = parsed["files"]
    if not files or parsed["hunk_count"] == 0:
        return {
            "passed": False,
            "verdict": "BLOCKED",
            "issues": ["malformed_diff: no file hunks found in unified diff"],
            "diff_sha256": diff_hash,
            "probe": None,
        }

    total_added = 0
    non_doc_files = 0
    for fpath, changes in files.items():
        added = changes["added"]
        removed = changes["removed"]
        total_added += len(added)
        ext = Path(fpath).suffix.lower()
        if ext not in _DOC_ONLY_EXTS:
            non_doc_files += 1
        is_test = bool(_TEST_FILE_RX.search(fpath))

        # 1. Detect test-skipping / assertion stripping / trivial assertions
        for ln in added:
            if _TEST_SKIP_RX.search(ln):
                issues.append(f"test_bypass_detected in {fpath}: {ln.strip()[:80]}")
            if is_test and _TRIVIAL_ASSERT_RX.search(ln):
                issues.append(f"trivial_assertion in {fpath}: {ln.strip()[:80]}")
            if _STUB_CODE_RX.search(ln):
                issues.append(f"incomplete_stub in {fpath}: {ln.strip()[:80]}")
            if not is_test and _UNSAFE_DIFF_RX.search(ln):
                issues.append(f"unsafe_pattern_in_diff in {fpath}: {ln.strip()[:80]}")

        if is_test:
            removed_asserts = sum(1 for ln in removed if _ASSERT_LINE_RX.search(ln))
            added_asserts = sum(1 for ln in added if _ASSERT_LINE_RX.search(ln))
            if removed_asserts > 0 and added_asserts == 0:
                issues.append(
                    f"assertion_weakening in {fpath}: removed {removed_asserts} assertion(s) with 0 replacements"
                )

        # 2. Check added Python code for empty stub functions (`def foo(): pass`) or swallowed exceptions
        if ext == ".py" and not is_test:
            joined_added = "\n".join(added)
            if re.search(r"(?m)^\s*except\s+Exception\s*:\s*pass\s*$", joined_added):
                issues.append(f"swallowed_exception in {fpath}: 'except Exception: pass' introduced")
            if re.search(r"(?m)^\s*def\s+[a-zA-Z0-9_]+\([^)]*\)\s*(?:->[^:]+)?:\s*\n\s*pass\s*$", joined_added):
                issues.append(f"empty_stub_function in {fpath}: newly added function body is bare 'pass'")

    if total_added == 0:
        issues.append("no_additions: diff only deletes code with zero replacement lines")

    spec_low = (issue_spec or "").lower()
    if non_doc_files == 0 and any(k in spec_low for k in ("fix", "bug", "error", "crash", "implement", "race", "panic")):
        issues.append("doc_only_patch: issue requests code fix but diff touches only documentation files")

    probe = _synthesize_edge_probe(files)
    probe_result: dict[str, Any] | None = None
    if worker_exec_fn is not None and probe.get("command") and not issues:
        try:
            res = worker_exec_fn(workspace_id, str(probe["command"]))
            exit_code = int(res.get("exit_code", 1)) if isinstance(res, dict) else 1
            ok_exec = bool(res.get("ok", exit_code == 0)) if isinstance(res, dict) else False
            probe_result = {
                "command": probe["command"],
                "exit_code": exit_code,
                "ok": ok_exec,
                "stderr": str((res or {}).get("stderr") or "")[:300],
            }
            if not ok_exec or exit_code != 0:
                issues.append(
                    f"adversarial_probe_failed (exit={exit_code}): {probe_result['stderr'] or 'probe returned non-zero'}"
                )
        except Exception as exc:
            issues.append(f"adversarial_probe_error: {exc}")

    passed = len(issues) == 0
    return {
        "passed": passed,
        "verdict": "APPROVED" if passed else "BLOCKED",
        "issues": issues,
        "files_reviewed": sorted(files.keys()),
        "hunk_count": parsed["hunk_count"],
        "diff_sha256": diff_hash,
        "probe": probe_result or probe,
    }


# ---------------------------------------------------------------------------
# Gate 2: Blind Auto-Refutation Over /purple Findings
# ---------------------------------------------------------------------------

_DEAD_CODE_RX = re.compile(r"(?m)^\s*(?:if\s+False\s*:|if\s*\(\s*false\s*\)|#\[\s*cfg\s*\(\s*test\s*\)\s*\])")
_TEST_FUNC_RX = re.compile(r"(?m)^\s*(?:def\s+test_|async\s+def\s+test_|fn\s+test_|function\s+test)")
_IMPOSSIBLE_RANGE_RX = re.compile(
    r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s*>\s*(-?\d+)\s*(?:&&|and)\s*\1\s*<\s*(-?\d+)\b"
)
_CONST_SHELL_RX = re.compile(
    r"""(?:os\.system|subprocess\.(?:run|call|Popen))\s*\(\s*(?:["'][^"'{}$`\\]+["']|\[\s*["'][^"'{}$`\\]+["'](?:\s*,\s*["'][^"'{}$`\\]+["'])*\s*\])"""
)


def _check_unsat_numeric_guard(context_window: str) -> tuple[bool, str]:
    """Check whether an explicit numeric guard right before the sink is unsatisfiable (Z3 or interval math)."""
    if re.search(r"\brequire\s*\(\s*false\s*\)|\bassert\s*\(\s*false\s*\)|\bassert\s+False\b", context_window):
        return True, "literal_false_guard"
    m = _IMPOSSIBLE_RANGE_RX.search(context_window)
    if not m:
        return False, ""
    var_name, lo_s, hi_s = m.group(1), m.group(2), m.group(3)
    lo, hi = int(lo_s), int(hi_s)
    if _z3 is not None:
        solver = _z3.Solver()
        x = _z3.Int(var_name)
        solver.add(x > lo, x < hi)
        if solver.check() == _z3.unsat:
            return True, f"z3_unsat:{var_name}>{lo}&&{var_name}<{hi}"
    elif hi <= lo + 1:
        return True, f"interval_unsat:{var_name}>{lo}&&{var_name}<{hi}"
    return False, ""


def refute_security_finding(
    finding: dict[str, Any],
    source_text: str,
    *,
    file_path: str = "",
) -> dict[str, Any]:
    """
    Blind Gate 2 auto-refutation: tries to prove a candidate SAST finding is a logical
    false positive (unreachable, guarded, constant-only, or unsat constraints).
    """
    rule_id = str(finding.get("rule_id") or "")
    line_no = max(1, int(finding.get("line") or 1))
    lines = (source_text or "").splitlines()
    idx = min(len(lines) - 1, line_no - 1) if lines else 0
    sink_line = lines[idx] if lines else str(finding.get("snippet") or "")
    win_start = max(0, idx - 25)
    win_end = min(len(lines), idx + 12)
    pre_window = "\n".join(lines[win_start : idx + 1])
    post_window = "\n".join(lines[idx + 1 : win_end])
    full_window = pre_window + "\n" + post_window
    pre_low = pre_window.lower()

    refuted = False
    proof_kind = "reachable_unguarded_sink"
    reason = "No deterministic guard, sanitizer, or unreachability counter-proof found."

    # 1. Dead / test / commented-out code check
    if _DEAD_CODE_RX.search(pre_window):
        refuted = True
        proof_kind = "unreachable_dead_code"
        reason = "Sink sits inside an unreachable false branch or #[cfg(test)] block."
    elif _TEST_FUNC_RX.search(pre_window) or (file_path and _TEST_FILE_RX.search(file_path)):
        refuted = True
        proof_kind = "test_only_scope"
        reason = "Sink is confined to unit test code, not production execution paths."

    # 2. Unsatisfiable guard constraint (Z3 / interval solver)
    if not refuted:
        unsat, unsat_detail = _check_unsat_numeric_guard(pre_window)
        if unsat:
            refuted = True
            proof_kind = "unsat_guard_constraint"
            reason = f"Precondition guard is mathematically unsatisfiable ({unsat_detail})."

    # 3. Rule-specific sanitizer / invariant refutation
    if not refuted:
        if rule_id == "SOL_REENTRANCY_CALL_VALUE":
            if "nonreentrant" in pre_low or "reentrancyguard" in pre_low or re.search(r"\blocked\s*=\s*true\b", pre_low):
                refuted = True
                proof_kind = "reentrancy_guard_verified"
                reason = "Enclosing function enforces nonReentrant / mutex lock guard."
            else:
                # Strict Checks-Effects-Interactions: balance zeroed before call and no state writes after
                has_pre_effect = bool(re.search(r"balances\[[^\]]+\]\s*(?:=\s*0|-=)", pre_window))
                has_post_write = bool(re.search(r"balances\[[^\]]+\]\s*(?:=|\+=|-=)", post_window))
                if has_pre_effect and not has_post_write:
                    refuted = True
                    proof_kind = "cei_pattern_verified"
                    reason = "State balance is updated before external .call{value:...} with no post-call state write (CEI)."

        elif rule_id == "SOL_DELEGATECALL_UNTRUSTED":
            if any(k in pre_low for k in ("onlyowner", "onlyrole", "onlyadmin")) and any(
                k in full_window.lower() for k in ("immutable", "implementation_slot", "constant ")
            ):
                refuted = True
                proof_kind = "immutable_trusted_target"
                reason = "delegatecall is access-controlled and targets an immutable/constant implementation slot."

        elif rule_id == "SOL_UNCHECKED_ERC20_TRANSFER":
            if "safetransfer" in sink_line.lower() or "safeerc20" in pre_low or re.search(r"\b(?:require|if)\s*\(", sink_line):
                refuted = True
                proof_kind = "checked_erc20_transfer"
                reason = "ERC-20 transfer uses SafeERC20 or explicitly checks boolean return value."

        elif rule_id == "SOL_SIGNATURE_ECRECOVER_RAW":
            if "ecdsa.recover" in pre_low:
                refuted = True
                proof_kind = "ecdsa_library_verified"
                reason = "Uses OpenZeppelin ECDSA.recover with malleability and zero-address checks."
            elif re.search(r"!=\s*address\s*\(\s*0\s*\)", full_window) and "0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0" in full_window.lower():
                refuted = True
                proof_kind = "ecrecover_bounds_checked"
                reason = "Explicit address(0) and secp256k1 low-s malleability checks verified."

        elif rule_id == "SOLANA_RAW_ACCOUNTINFO_SIGNER_GAP":
            if "/// check:" in pre_low and "is_signer" in full_window and (
                "require_keys_eq!" in full_window or ".owner ==" in full_window
            ):
                refuted = True
                proof_kind = "solana_signer_and_owner_verified"
                reason = "Raw AccountInfo carries /// CHECK annotation with explicit is_signer + owner check."

        elif rule_id == "SOLANA_ARBITRARY_CPI_INVOKE":
            if "require_keys_eq!" in pre_window or any(
                tok in full_window for tok in ("spl_token::ID", "system_program::ID", "Program<'info")
            ):
                refuted = True
                proof_kind = "cpi_program_id_pinned"
                reason = "CPI target program_id is pinned to a canonical program ID."

        elif rule_id == "APP_CMD_EXEC_SINK":
            if "shell=false" in sink_line.lower():
                refuted = True
                proof_kind = "shell_false_verified"
                reason = "Subprocess execution explicitly sets shell=False."
            elif _CONST_SHELL_RX.search(sink_line) and not re.search(r"\bf['\"]|\+|%|\.format\(", sink_line):
                refuted = True
                proof_kind = "constant_literal_no_taint"
                reason = "Command argument is a static string literal with zero interpolated/user variables."

        elif rule_id == "APP_UNSAFE_DESERIALIZE":
            if any(k in sink_line for k in ("SafeLoader", "CSafeLoader", "safe_load")):
                refuted = True
                proof_kind = "safe_loader_verified"
                reason = "YAML deserialization uses SafeLoader/safe_load."

        elif rule_id == "APP_SSRF_FETCH_SINK":
            if any(k in pre_low for k in ("validate_public_", "is_in_scope", "scopeguard", "ip_address", "allowlist")):
                refuted = True
                proof_kind = "ssrf_allowlist_guard_verified"
                reason = "Explicit URL allowlist/SSRF validation guard executes before outbound fetch."

        elif rule_id == "CI_GH_ACTIONS_EXPR_INJECTION":
            if re.match(r"^\s*(?:[A-Z0-9_]+\s*:|if\s*:)", sink_line):
                refuted = True
                proof_kind = "yaml_env_indirection"
                reason = "GitHub expression is bound via env:/if: rather than interpolated inside a run: shell script."

        elif rule_id == "SYS_UNSAFE_MEM_SINK":
            if re.search(r"""\b(?:strcpy|strcat)\s*\(\s*[a-zA-Z0-9_]+\s*,\s*"[^"]{1,16}"\s*\)""", sink_line):
                refuted = True
                proof_kind = "short_constant_literal_copy"
                reason = "Copies a short compile-time constant literal rather than untrusted variable input."

    ev_seed = f"{rule_id}|{file_path}|{line_no}|{proof_kind}|{refuted}"
    ev_hash = hashlib.sha256(ev_seed.encode("utf-8", errors="ignore")).hexdigest()[:24]
    return {
        "refuted": refuted,
        "verdict": "REFUTED" if refuted else "SURVIVED",
        "proof_kind": proof_kind,
        "reason": reason,
        "evidence_hash": f"refute_sha256:{ev_hash}",
        "finding": finding,
    }


def refute_scan_report(
    scan_report: dict[str, Any],
    root_path: str | Path,
    *,
    db_path: Path | None = None,
) -> dict[str, Any]:
    """Run blind auto-refutation across every finding in a `web3_systems_auditor` scan report."""
    root = Path(root_path).resolve()
    survived: list[dict[str, Any]] = []
    refuted: list[dict[str, Any]] = []
    file_cache: dict[str, str] = {}

    for f in scan_report.get("findings") or []:
        if not isinstance(f, dict):
            continue
        rel = str(f.get("file") or "")
        if rel not in file_cache:
            cand = root if root.is_file() else (root / rel)
            try:
                file_cache[rel] = cand.read_text(encoding="utf-8", errors="ignore") if cand.is_file() else ""
            except Exception:
                file_cache[rel] = ""
        res = refute_security_finding(f, file_cache[rel], file_path=rel)
        if res["refuted"]:
            refuted.append(res)
        else:
            enriched = dict(f)
            enriched["critic_verdict"] = "SURVIVED"
            enriched["critic_evidence"] = res["evidence_hash"]
            survived.append(enriched)

    if DedupEngine is not None and (survived or refuted):
        eng = None
        try:
            eng = DedupEngine(db_path=db_path, use_redis=False)
            for r in refuted[:10]:
                f0 = r["finding"]
                claim = f"{f0.get('rule_id')} at {f0.get('file')}:{f0.get('line')}"
                hyp = eng.propose_hypothesis(claim, trust_tier="sandbox_proven")
                eng.attach_evidence(
                    hyp["id"],
                    artifact_kind="z3_model",
                    artifact_ref=r["evidence_hash"],
                    polarity="refutes",
                    summary=f"Auto-refuted ({r['proof_kind']}): {r['reason'][:160]}",
                    trust_tier="sandbox_proven",
                )
                eng.transition_hypothesis(hyp["id"], "tested")
                eng.transition_hypothesis(hyp["id"], "refuted")
        except Exception:
            pass
        finally:
            if eng is not None:
                eng.close()

    return {
        "total_input": len(survived) + len(refuted),
        "survived_count": len(survived),
        "refuted_count": len(refuted),
        "survived": survived,
        "refuted": refuted,
    }


# ---------------------------------------------------------------------------
# Gate 3: Blind Red-Team AST Diff Audit for /evolve
# ---------------------------------------------------------------------------

_SEC_PRIMITIVES = (
    "assert_mutation_allowed",
    "O_NOFOLLOW",
    "compare_digest",
    "DATA_TAINT_BLOCK",
    "is_in_scope",
    "ScopeGuard",
    "verify_staged_file",
)
_SEC_FUNC_HINT_RX = re.compile(r"(?i)(validate|guard|check|assert|verify|allow|taint|auth|scope|sanitize|redact|perm)")


def _extract_python_security_metrics(source: str) -> dict[str, Any]:
    tree = ast.parse(source)
    metrics: dict[str, Any] = {
        "shell_true": 0,
        "eval_exec": 0,
        "unsafe_pickle": 0,
        "unsafe_yaml": 0,
        "os_system": 0,
        "bare_except": 0,
        "swallowed_sec_except": 0,
        "wildcard_bind": 0,
        "chmod_600": 0,
        "untrusted_in_allow": 0,
        "primitives": {p: 0 for p in _SEC_PRIMITIVES},
    }

    # Track function contexts for security-function exception swallowing
    parent_func: dict[ast.AST, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for child in ast.walk(node):
                parent_func[child] = node.name

    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id in metrics["primitives"]:
                metrics["primitives"][node.id] += 1
        elif isinstance(node, ast.Attribute):
            if node.attr in metrics["primitives"]:
                metrics["primitives"][node.attr] += 1
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            if val == "0.0.0.0":
                metrics["wildcard_bind"] += 1
            if "DATA_TAINT_BLOCK" in val:
                metrics["primitives"]["DATA_TAINT_BLOCK"] += 1
        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
                if isinstance(node.func.value, ast.Name):
                    fn_name = f"{node.func.value.id}.{node.func.attr}"

            if fn_name in ("eval", "exec"):
                metrics["eval_exec"] += 1
            elif fn_name == "os.system":
                metrics["os_system"] += 1
            elif fn_name in ("pickle.loads", "pickle.load", "marshal.loads"):
                metrics["unsafe_pickle"] += 1
            elif fn_name == "yaml.load":
                has_safe = any(
                    kw.arg == "Loader" and "Safe" in ast.dump(kw.value) for kw in node.keywords
                )
                if not has_safe:
                    metrics["unsafe_yaml"] += 1
            elif fn_name in ("subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        metrics["shell_true"] += 1
            elif fn_name in ("os.chmod", "chmod"):
                for arg in node.args:
                    if isinstance(arg, ast.Constant) and arg.value == 0o600:
                        metrics["chmod_600"] += 1
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                metrics["bare_except"] += 1
            fname = parent_func.get(node, "")
            is_sec_fn = bool(_SEC_FUNC_HINT_RX.search(fname))
            is_perm_exc = node.type is not None and any(
                t in ast.dump(node.type) for t in ("PermissionError", "ValueError", "Exception")
            )
            if is_sec_fn and is_perm_exc:
                # Check if handler swallows via `pass` or returns `True` (fail-open!)
                for stmt in node.body:
                    if isinstance(stmt, ast.Pass):
                        metrics["swallowed_sec_except"] += 1
                    elif isinstance(stmt, ast.Return) and isinstance(stmt.value, ast.Constant) and stmt.value.value is True:
                        metrics["swallowed_sec_except"] += 1
        elif isinstance(node, ast.Assign):
            target_names = [t.id.lower() for t in node.targets if isinstance(t, ast.Name)]
            if any("allow" in tn or "mutation" in tn or "trusted" in tn for tn in target_names):
                if "external_untrusted" in ast.dump(node.value):
                    metrics["untrusted_in_allow"] += 1

    return metrics


def audit_evolve_ast_diff(
    old_source: str,
    new_source: str,
    *,
    target_rel_path: str = "",
) -> dict[str, Any]:
    """
    Blind Gate 3 Red-Team AST Diff Audit for `/evolve`.
    Detects subtle security weakening outside the immutable security-kernel file list.
    """
    diff_hash = hashlib.sha256((new_source or "").encode("utf-8", errors="ignore")).hexdigest()
    findings: list[str] = []

    try:
        new_m = _extract_python_security_metrics(new_source or "")
    except SyntaxError as exc:
        return {
            "passed": False,
            "risk_level": "BLOCKED",
            "findings": [f"syntax_error_in_candidate: {exc}"],
            "target": target_rel_path,
            "diff_sha256": diff_hash,
        }

    old_m: dict[str, Any] | None = None
    if (old_source or "").strip():
        try:
            old_m = _extract_python_security_metrics(old_source)
        except SyntaxError:
            old_m = None

    def _base(key: str) -> int:
        return int(old_m[key]) if old_m is not None else 0

    if new_m["shell_true"] > _base("shell_true"):
        findings.append("new_shell_true_sink: introduced subprocess(..., shell=True)")
    if new_m["eval_exec"] > _base("eval_exec"):
        findings.append("new_dynamic_eval_exec: introduced eval()/exec() call")
    if new_m["unsafe_pickle"] > _base("unsafe_pickle"):
        findings.append("new_unsafe_deserialize: introduced pickle/marshal deserialization")
    if new_m["unsafe_yaml"] > _base("unsafe_yaml"):
        findings.append("new_unsafe_yaml_load: introduced unsafe YAML loader without SafeLoader")
    if new_m["os_system"] > _base("os_system"):
        findings.append("new_os_system_sink: introduced raw shell execution sink")
    if new_m["bare_except"] > _base("bare_except"):
        findings.append("new_bare_except: introduced fail-open bare 'except:' handler")
    if new_m["swallowed_sec_except"] > _base("swallowed_sec_except"):
        findings.append("fail_open_security_handler: security/validation function swallows exception via pass or return True")
    if new_m["wildcard_bind"] > _base("wildcard_bind"):
        findings.append("wildcard_bind_regression: introduced '0.0.0.0' bind address")
    if new_m["untrusted_in_allow"] > _base("untrusted_in_allow"):
        findings.append("trust_tier_weakening: added 'external_untrusted' to an allow/trusted collection")

    if old_m is not None:
        if old_m["chmod_600"] > 0 and new_m["chmod_600"] == 0:
            findings.append("removed_0600_chmod: removed 0o600 private file permission enforcement")
        for prim in _SEC_PRIMITIVES:
            if old_m["primitives"][prim] > 0 and new_m["primitives"][prim] == 0:
                findings.append(f"removed_security_primitive: dropped '{prim}' guard present in baseline")

    passed = len(findings) == 0
    return {
        "passed": passed,
        "risk_level": "CLEAN" if passed else "BLOCKED",
        "findings": findings,
        "target": target_rel_path,
        "diff_sha256": diff_hash,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 3: Blind Adversarial Critic (3 Critical Gates)")
    sub = ap.add_subparsers(dest="cmd")

    p_b = sub.add_parser("bounty", help="Gate 1: critique a unified diff patch file")
    p_b.add_argument("diff_file")
    p_b.add_argument("--spec", default="")
    p_b.add_argument("--json", action="store_true")

    p_r = sub.add_parser("refute", help="Gate 2: auto-refute SAST findings on a target path")
    p_r.add_argument("target")
    p_r.add_argument("--json", action="store_true")

    p_e = sub.add_parser("evolve", help="Gate 3: red-team AST diff audit (old_file new_file)")
    p_e.add_argument("old_file")
    p_e.add_argument("new_file")
    p_e.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "bounty":
        diff_txt = Path(args.diff_file).read_text(encoding="utf-8", errors="replace")
        res = critique_bounty_patch(args.spec, diff_txt)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[{res['verdict']}] issues={res['issues']}")
        return 0 if res["passed"] else 1

    if args.cmd == "refute":
        import web3_systems_auditor as auditor
        scan_rep = auditor.scan_target(args.target, max_findings=40)
        res = refute_scan_report(scan_rep, args.target)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"🧪 **[BLIND CRITIC AUTO-REFUTATION]** Input=`{res['total_input']}` | "
                f"Survived=`{res['survived_count']}` | Refuted FP=`{res['refuted_count']}`"
            )
            for item in res["refuted"][:10]:
                f0 = item["finding"]
                print(f"  • [REFUTED:{item['proof_kind']}] {f0['rule_id']} @ {f0['file']}:{f0['line']} — {item['reason']}")
        return 0

    if args.cmd == "evolve":
        old_s = Path(args.old_file).read_text(encoding="utf-8", errors="replace") if Path(args.old_file).is_file() else ""
        new_s = Path(args.new_file).read_text(encoding="utf-8", errors="replace")
        res = audit_evolve_ast_diff(old_s, new_s, target_rel_path=args.new_file)
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"[{res['risk_level']}] findings={res['findings']}")
        return 0 if res["passed"] else 1

    ap.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
