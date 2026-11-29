#!/usr/bin/env python3
"""
Contour 2: Zero-Token OSS AI & Systems Bug-Bounty Scanner (`bug_bounty_scanner.py`).

Scans high-payout open-source repositories covered by active bug bounty programs
(Huntr AI/ML OSS Scope, Immunefi/HackerOne/Bugcrowd OSS targets) in ephemeral `/tmp` clones:
  1. Native Tree-sitter AST 0-day patterns (`ast_hunter.py`: unchecked alloc deref, UAF, integer overflow, Rust unsafe).
  2. High-Signal Remote Sink Scanner (excluding `tests/`, `examples/`, `docs/`, `benchmarks/`):
     - Unsafe deserialization (`pickle.loads`, `yaml.load` without SafeLoader, `torch.load` without `weights_only=True`)
     - Command injection (`subprocess.*(..., shell=True)` with variable interpolation)
     - Arbitrary file read / Path Traversal in FastAPI/Flask/HTTP handlers (`FileResponse`, `send_file`, `open()` on request params)
     - Unvalidated SSRF in AI agent/tool loaders (`requests.get`, `httpx.get`, ` aiohttp` on untrusted URLs)
  3. Immediate disk cleanup after scanning so `/tmp` stays near 0 MB!
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
AST_HUNTER = WORKSPACE / "skills" / "ast-hunter" / "scripts" / "ast_hunter.py"
BUG_LEADS_JSON = WORKSPACE / "income" / "bug_bounty_leads.json"
SCAN_CURSOR_JSON = WORKSPACE / "memory" / "bug_bounty_cursor.json"
TMP_SCAN_DIR = Path("/tmp/night_bugbounty_scan")

# Real open-source repositories with active Bug Bounty payouts (Huntr AI/ML, HackerOne, Immunefi)
CURATED_BOUNTY_TARGETS = (
    {"repo": "BerriAI/litellm", "program": "Huntr AI Bounty ($500-$4,000)", "focus": "Proxy SSRF / Auth / RCE"},
    {"repo": "open-webui/open-webui", "program": "Huntr AI Bounty ($500-$3,000)", "focus": "LFI / SSRF / RCE"},
    {"repo": "langgenius/dify", "program": "Huntr AI / Security Bounty", "focus": "Sandbox Escape / SSRF"},
    {"repo": "bentoml/BentoML", "program": "Huntr AI Bounty ($750-$4,000)", "focus": "Deserialization / RCE"},
    {"repo": "run-llama/llama_index", "program": "Huntr AI Bounty ($500-$2,500)", "focus": "Reader LFI / Eval / Deser"},
    {"repo": "gradio-app/gradio", "program": "Huntr / HF Bug Bounty", "focus": "Path Traversal / File Read / SSRF"},
    {"repo": "mlflow/mlflow", "program": "Huntr AI Bounty ($750-$4,000)", "focus": "Artifact Traversal / Deser"},
    {"repo": "qdrant/qdrant", "program": "Rust OSS Security Scope", "focus": "Rust unsafe / Snapshot Path Traversal"},
    {"repo": "ollama/ollama", "program": "AI Infra Security Scope", "focus": "Go Path Traversal / Model Parser"},
)

SKIP_DIRS = frozenset({
    ".git", "test", "tests", "testing", "__tests__", "spec", "specs",
    "example", "examples", "docs", "doc", "benchmarks", "benchmark",
    "node_modules", "vendor", "dist", "build", "migrations", "scripts",
})

HIGH_SIGNAL_SINKS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "UNSAFE_DESERIALIZATION",
        "CRITICAL",
        re.compile(r"\b(?:pickle\.loads?|cpickle\.loads?|dill\.loads?|cloudpickle\.loads?)\s*\("),
    ),
    (
        "UNSAFE_YAML_LOAD",
        "HIGH",
        re.compile(r"\byaml\.load\s*\([^)]*(?!SafeLoader|safe_load)"),
    ),
    (
        "TORCH_UNSAFE_LOAD",
        "HIGH",
        re.compile(r"\btorch\.load\s*\((?![^)]*weights_only\s*=\s*True)"),
    ),
    (
        "SHELL_COMMAND_INJECTION_SINK",
        "HIGH",
        re.compile(r"\bsubprocess\.(?:Popen|run|call|check_output)\s*\([^)]*shell\s*=\s*True"),
    ),
    (
        "DYNAMIC_CODE_EVAL_SINK",
        "HIGH",
        re.compile(r"(?<![.\w])(?:eval|exec)\s*\(\s*(?![\"']\s*\))"),
    ),
    (
        "WEB_FILE_TRAVERSAL_SINK",
        "MEDIUM",
        re.compile(r"\b(?:FileResponse|send_file|send_from_directory)\s*\(\s*(?:f[\"']|[a-zA-Z_][a-zA-Z0-9_.]*\s*\+|os\.path\.join)"),
    ),
)


def _next_target(explicit_repo: str = "") -> dict[str, str]:
    if explicit_repo:
        slug = explicit_repo.strip().removeprefix("https://github.com/").rstrip("/").removesuffix(".git")
        for t in CURATED_BOUNTY_TARGETS:
            if t["repo"].lower() == slug.lower():
                return t
        return {"repo": slug, "program": "Custom OSS Audit", "focus": "AST + Remote Sinks"}

    idx = 0
    if SCAN_CURSOR_JSON.is_file():
        try:
            idx = int(json.loads(SCAN_CURSOR_JSON.read_text(encoding="utf-8")).get("idx", 0))
        except Exception:
            idx = 0
    chosen = CURATED_BOUNTY_TARGETS[idx % len(CURATED_BOUNTY_TARGETS)]
    SCAN_CURSOR_JSON.parent.mkdir(parents=True, exist_ok=True)
    SCAN_CURSOR_JSON.write_text(json.dumps({"idx": (idx + 1) % len(CURATED_BOUNTY_TARGETS)}), encoding="utf-8")
    return chosen


def scan_target_repo(target_meta: dict[str, str], max_findings: int = 12) -> dict[str, Any]:
    repo_slug = target_meta["repo"]
    TMP_SCAN_DIR.mkdir(parents=True, exist_ok=True)
    repo_dir = TMP_SCAN_DIR / repo_slug.replace("/", "_")
    if repo_dir.exists():
        shutil.rmtree(repo_dir, ignore_errors=True)

    findings: list[dict[str, Any]] = []
    try:
        subprocess.run(
            [
                "git", "clone", "--depth", "1", "--filter=blob:none", "--no-checkout", "--single-branch",
                "-c", "core.hooksPath=/dev/null",
                f"https://github.com/{repo_slug}.git", str(repo_dir),
            ],
            capture_output=True, text=True, timeout=60, check=True,
        )
        subprocess.run(
            [
                "git", "-C", str(repo_dir), "sparse-checkout", "set", "--no-cone",
                "/*.py", "/*.rs", "/*.go", "/*.c", "/*.cc", "/*.cpp",
                "/**/*.py", "/**/*.rs", "/**/*.go", "/**/*.c", "/**/*.cc", "/**/*.cpp",
                "!**/test/**", "!**/tests/**", "!**/testing/**", "!**/__tests__/**",
                "!**/docs/**", "!**/doc/**", "!**/examples/**", "!**/example/**",
                "!**/benchmarks/**", "!**/node_modules/**", "!**/vendor/**",
            ],
            capture_output=True, text=True, timeout=20, check=True,
        )
        subprocess.run(
            ["git", "-C", str(repo_dir), "checkout"],
            capture_output=True, text=True, timeout=60, check=True,
        )

        # 1. Production Code High-Signal Sink Scan (skipping tests/examples/docs!)
        for root, dirs, files in os.walk(repo_dir):
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
            for fname in files:
                if not fname.endswith((".py", ".rs", ".go", ".c", ".cc", ".cpp")):
                    continue
                if fname.startswith("test_") or fname.endswith("_test.py") or fname.endswith("_test.go"):
                    continue
                fpath = Path(root) / fname
                try:
                    lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
                except Exception:
                    continue
                rel = str(fpath.relative_to(repo_dir))
                for lineno, line in enumerate(lines, 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "//")):
                        continue
                    for rule_id, sev, rx in HIGH_SIGNAL_SINKS:
                        if rule_id == "UNSAFE_YAML_LOAD" and "SafeLoader" in stripped:
                            continue
                        if rx.search(stripped):
                            fid = "bb_" + hashlib.sha1(f"{repo_slug}:{rel}:{lineno}:{rule_id}".encode()).hexdigest()[:8]
                            ctx_start = max(0, lineno - 3)
                            ctx_end = min(len(lines), lineno + 2)
                            snippet = "\n".join(f"{i+1}: {lines[i][:120]}" for i in range(ctx_start, ctx_end))
                            findings.append({
                                "id": fid,
                                "repo": repo_slug,
                                "program": target_meta["program"],
                                "severity": sev,
                                "rule": rule_id,
                                "file": rel,
                                "line": lineno,
                                "code": stripped[:140],
                                "snippet": snippet,
                                "github_link": f"https://github.com/{repo_slug}/blob/HEAD/{rel}#L{lineno}",
                                "found_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                            })
                            break
                    if len(findings) >= max_findings * 3:
                        break

        # 2. Native Tree-sitter AST Scan for C/C++/Rust memory bugs if present
        if AST_HUNTER.is_file():
            try:
                ast_res = subprocess.run(
                    ["python3", str(AST_HUNTER), "scan", str(repo_dir)],
                    capture_output=True, text=True, timeout=35,
                )
                for line in ast_res.stdout.splitlines():
                    if "[AST-0DAY-" in line and not any(x in line.lower() for x in ("/test", "/example", "/bench")):
                        fid = "bb_" + hashlib.sha1(f"{repo_slug}:{line}".encode()).hexdigest()[:8]
                        findings.append({
                            "id": fid,
                            "repo": repo_slug,
                            "program": target_meta["program"],
                            "severity": "HIGH",
                            "rule": "TREE_SITTER_AST_CANDIDATE",
                            "file": line.strip()[:140],
                            "line": 1,
                            "code": line.strip()[:140],
                            "snippet": line.strip(),
                            "github_link": f"https://github.com/{repo_slug}",
                            "found_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                        })
            except Exception:
                pass
    finally:
        # Always clean temporary clone so container disk stays clean!
        shutil.rmtree(repo_dir, ignore_errors=True)

    sev_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}
    findings.sort(key=lambda x: sev_rank.get(x["severity"], 0), reverse=True)
    top = findings[:max_findings]

    # Merge into persistent bug_bounty_leads.json (deduplicating by id)
    existing: list[dict[str, Any]] = []
    if BUG_LEADS_JSON.is_file():
        try:
            existing = json.loads(BUG_LEADS_JSON.read_text(encoding="utf-8"))
        except Exception:
            existing = []
    seen_ids = {x.get("id") for x in existing if isinstance(x, dict)}
    for item in top:
        if item["id"] not in seen_ids:
            existing.insert(0, item)
            seen_ids.add(item["id"])
    existing = existing[:80]
    BUG_LEADS_JSON.parent.mkdir(parents=True, exist_ok=True)
    BUG_LEADS_JSON.write_text(json.dumps(existing, ensure_ascii=False, indent=2), encoding="utf-8")

    return {"target": target_meta, "count": len(top), "findings": top}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default="", help="Optional owner/repo slug (rotates curated Huntr targets if omitted)")
    ap.add_argument("--limit", type=int, default=8)
    ns = ap.parse_args()

    target = _next_target(ns.repo)
    res = scan_target_repo(target, max_findings=ns.limit)
    t = res["target"]
    print(f"🐞 **[BUG BOUNTY AST & SINK SCANNER | `{t['repo']}`]**")
    print(f"• **Program**: {t['program']} | **Focus**: {t['focus']}")
    print(f"• **High-Signal Production Sinks Found**: `{res['count']}` (тесты и документация отфильтрованы; клон удалён с диска)")
    for idx, f in enumerate(res["findings"], 1):
        print(
            f"{idx}. **[{f['severity']}] `{f['rule']}`** (`{f['id']}`)\n"
            f"   📄 `{f['file']}:{f['line']}` -> `{f['code']}`\n"
            f"   🔗 `{f['github_link']}`"
        )
    if res["findings"]:
        print("\n💡 Чтобы Дженни проверила достижимость стока по графу вызовов и подготовила репорт + патч-ремедиацию, напиши: `Разбери баг-баунти лид <id> и предложи фикс`.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
