#!/usr/bin/env python3
"""
Zero-Token Self-Telemetry & Code-Quality Bottleneck Analyzer (`self_optimizer.py` -> `/evolve audit`).

Scans Jenny's own runtime telemetry, cron jobs, session bloat, and skill Python AST
to produce a concrete, evidence-backed Self-Optimization Backlog (`memory/self_optimization_backlog.json`, 0600)
at 0 LLM tokens — giving Jenny real engineering targets to optimize via `/evolve propose`.

Usage:
  self_optimizer.py [--json] [--top 12]
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import stat
import tempfile
import time
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
DATA_DIR = WORKSPACE.parent
BACKLOG_JSON = WORKSPACE / "memory" / "self_optimization_backlog.json"

_SEV_RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".sopt_", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _scan_skill_ast(skill_file: Path, rel_path: str) -> list[dict[str, Any]]:
    """Pure AST static quality audit for a single workspace skill script."""
    findings: list[dict[str, Any]] = []
    try:
        src = skill_file.read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src, filename=str(skill_file))
    except SyntaxError as exc:
        return [{
            "severity": "HIGH",
            "category": "bugfix",
            "target": rel_path,
            "line": exc.lineno or 1,
            "issue": f"SyntaxError: {exc.msg}",
            "action": "Fix syntax immediately and verify with py_compile.",
        }]
    except Exception:
        return []

    bare_excepts: list[int] = []
    missing_timeouts: list[tuple[int, str]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            bare_excepts.append(node.lineno)
        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            elif isinstance(node.func, ast.Name):
                fn_name = node.func.id
            if fn_name in ("urlopen", "run", "check_output", "check_call"):
                # Confirm it's likely urllib/subprocess (not asyncio.run or custom)
                owner = ""
                if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                    owner = node.func.value.id
                elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Attribute):
                    owner = node.func.value.attr
                if (fn_name == "urlopen" and owner in ("request", "urllib", "")) or (
                    fn_name in ("run", "check_output", "check_call") and owner == "subprocess"
                ):
                    kw_names = {kw.arg for kw in node.keywords if kw.arg}
                    if "timeout" not in kw_names:
                        missing_timeouts.append((node.lineno, f"{owner}.{fn_name}" if owner else fn_name))

    if missing_timeouts:
        ln, call_name = missing_timeouts[0]
        findings.append({
            "severity": "HIGH",
            "category": "reliability",
            "target": rel_path,
            "line": ln,
            "issue": f"{len(missing_timeouts)} blocking `{call_name}()` call(s) missing explicit `timeout=` (e.g. L{ln})",
            "action": "Add bounded `timeout=` to prevent hung workers or cron stalls.",
        })

    if len(bare_excepts) >= 2:
        findings.append({
            "severity": "MEDIUM",
            "category": "reliability",
            "target": rel_path,
            "line": bare_excepts[0],
            "issue": f"{len(bare_excepts)} bare `except:` clause(s) (first at L{bare_excepts[0]}) catching BaseException",
            "action": "Narrow to `except Exception:` (or specific error classes) so SIGINT/SystemExit are never swallowed.",
        })

    line_count = src.count("\n") + 1
    if line_count > 950:
        findings.append({
            "severity": "LOW",
            "category": "refactor",
            "target": rel_path,
            "line": 1,
            "issue": f"Monolithic script ({line_count} lines) increases LLM context cost during self-edits",
            "action": "Extract pure helpers into modular library functions to cut edit token cost.",
        })

    st = skill_file.stat()
    if not (st.st_mode & stat.S_IXUSR):
        findings.append({
            "severity": "LOW",
            "category": "ops",
            "target": rel_path,
            "line": 1,
            "issue": "Script missing owner executable bit (+x)",
            "action": "Run lab_doctor or chmod +x on script.",
        })
    return findings


def run_self_audit(workspace: Path | None = None, *, save: bool = True) -> dict[str, Any]:
    """Run full 0-token telemetry & AST self-audit across workspace skills, crons, quota & sessions."""
    ws = workspace or WORKSPACE
    data_dir = ws.parent
    now = time.time()
    findings: list[dict[str, Any]] = []

    # 1. AST & Code Quality Scan across all workspace skills/*/scripts/*.py
    skills_dir = ws / "skills"
    scripts_scanned = 0
    if skills_dir.is_dir():
        for py_file in sorted(skills_dir.glob("*/scripts/*.py")):
            if py_file.name.startswith("_"):
                continue
            scripts_scanned += 1
            rel = str(py_file.relative_to(ws))
            findings.extend(_scan_skill_ast(py_file, rel))

    # 2. Cron Efficiency & Failure Audit
    cron_file = ws / "cron" / "jobs.json"
    cron_total = 0
    if cron_file.is_file():
        try:
            cdata = json.loads(cron_file.read_text(encoding="utf-8"))
            for job in cdata.get("jobs") or []:
                if not isinstance(job, dict) or not job.get("enabled", True):
                    continue
                payload = job.get("payload") or {}
                if payload.get("kind") != "agent_turn":
                    continue
                cron_total += 1
                msg = str(payload.get("message") or "").strip()
                jname = str(job.get("name") or job.get("id") or "cron")
                if not msg.startswith("python3 ") or "\n" in msg:
                    findings.append({
                        "severity": "HIGH",
                        "category": "perf",
                        "target": "cron/jobs.json",
                        "line": 1,
                        "issue": f"Cron job `{jname}` is NOT on zero-token Python fast-path (burns LLM quota on every tick!)",
                        "action": "Convert payload message to single-line `python3 <workspace>/skills/.../*.py`.",
                    })
                st = job.get("state") or {}
                if st.get("lastStatus") not in (None, "ok"):
                    findings.append({
                        "severity": "HIGH",
                        "category": "reliability",
                        "target": "cron/jobs.json",
                        "line": 1,
                        "issue": f"Cron job `{jname}` last status = `{st.get('lastStatus')}` ({str(st.get('lastError') or '')[:80]})",
                        "action": "Inspect failing cron script and propose a fix via `/evolve propose`.",
                    })
        except Exception:
            pass

    # 3. LLM Incident & Quota Hotspot Analysis (last 24h)
    inc_file = ws / "memory" / "llm_incidents.json"
    inc_24h = 0
    if inc_file.is_file():
        try:
            incs = json.loads(inc_file.read_text(encoding="utf-8"))
            by_kind: dict[str, int] = {}
            for inc in incs if isinstance(incs, list) else []:
                if isinstance(inc, dict) and float(inc.get("ts") or 0) >= (now - 86400):
                    inc_24h += 1
                    k = str(inc.get("code") or inc.get("kind") or "error")
                    by_kind[k] = by_kind.get(k, 0) + 1
            if inc_24h >= 5:
                summary_str = ", ".join(f"{k}={v}" for k, v in sorted(by_kind.items(), key=lambda x: -x[1])[:4])
                findings.append({
                    "severity": "MEDIUM",
                    "category": "perf",
                    "target": "memory/llm_incidents.json",
                    "line": 1,
                    "issue": f"{inc_24h} LLM quota/API incidents in last 24h ({summary_str})",
                    "action": "Trim redundant prompts/context, ensure background tasks stay 0-token, or top up Paid AI Studio credits.",
                })
        except Exception:
            pass

    # 4. Session JSONL Disk/Context Pressure Check
    sess_root = data_dir / "sessions"
    if sess_root.is_dir():
        for sf in sess_root.rglob("*.jsonl"):
            try:
                sz_mb = sf.stat().st_size / (1024 * 1024)
                if sz_mb >= 8.0:
                    findings.append({
                        "severity": "MEDIUM",
                        "category": "perf",
                        "target": f"sessions/{sf.name}",
                        "line": 1,
                        "issue": f"Large session transcript ({sz_mb:.1f} MB) slows reload & archival",
                        "action": "Consider rotating or compacting stale archived turns.",
                    })
            except OSError:
                pass

    findings.sort(key=lambda f: (_SEV_RANK.get(f["severity"], 0), f["target"]), reverse=True)
    report = {
        "scanned_at_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(now)),
        "scripts_scanned": scripts_scanned,
        "cron_jobs_checked": cron_total,
        "incidents_24h": inc_24h,
        "total_findings": len(findings),
        "findings": findings[:30],
    }
    if save:
        _atomic_write_json(ws / "memory" / "self_optimization_backlog.json", report)
    return report


def format_audit_report(report: dict[str, Any], top: int = 10) -> str:
    findings = report.get("findings") or []
    lines = [
        f"🔬 **[BASTION SELF-OPTIMIZER | 0-TOKEN AUDIT | {report.get('scanned_at_utc', '')}]**",
        f"• Скриптов проверено (AST): `{report.get('scripts_scanned', 0)}` | "
        f"Кронов: `{report.get('cron_jobs_checked', 0)}` | Инцидентов 24ч: `{report.get('incidents_24h', 0)}`",
        f"• Найдено точек оптимизации: `{len(findings)}`",
    ]
    if not findings:
        lines.append("\n✅ **ИДЕАЛЬНО ЧИСТО!** Все скиллы, таймауты, кроны и телеметрия в эталонном состоянии.")
        return "\n".join(lines)

    lines.append("")
    for idx, f in enumerate(findings[:top], 1):
        icon = "🔥" if f["severity"] == "HIGH" else ("⚡" if f["severity"] == "MEDIUM" else "💡")
        lines.append(
            f"{idx}. {icon} **[{f['severity']} | {f['category']}]** `{f['target']}:{f['line']}`\n"
            f"   • Проблема: {f['issue']}\n"
            f"   • Оптимизация: {f['action']}"
        )
    lines.append(
        "\n🧬 Чтобы Дженни безопасно проапгрейдила любой пункт: "
        "`evolve_manager.py propose \"<заголовок>\" \"<файл>\" \"/tmp/new.py\" [--test-cmd \"...\"]` -> твоё **«подтверждаю»**!"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="self_optimizer.py")
    p.add_argument("--json", action="store_true")
    p.add_argument("--top", type=int, default=10)
    ns = p.parse_args(argv)
    rep = run_self_audit()
    if ns.json:
        print(json.dumps(rep, ensure_ascii=False, indent=2))
    else:
        print(format_audit_report(rep, top=ns.top))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
