#!/usr/bin/env python3
"""
Upgrade 3: B2B External AI-Agent / MCP Security Assessment & Client Report Generator
(`external_audit_report.py`).

Turns BastionLab's internal verification primitives (`api_policy_diff.py`, Lethal Trifecta
checks, prompt-injection boundary probes, and `detection_forge.py`) into a commercial-grade
**External Audit Mode** for assessing client AI agents, MCP servers, and APIs (strictly
under explicit client scope allowlist) and rendering a clean, client-ready **Markdown + HTML**
report (ready for headless CDP PDF export):
  1. 1-Page Executive Summary for CISO / CTO / CEO (Risk Rating, Scorecard, Remediation Roadmap)
  2. Technical Findings with Severity, CWE, Redacted Reproducible PoC, Concrete Patch Guidance,
     and Defensive Detection Rules (Sigma + Suricata + eBPF)
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
REPORTS_DIR = WORKSPACE / "research" / "client_audit_reports"

for _p in (
    SCRIPT_DIR,
    WORKSPACE / "skills" / "purple-apt" / "scripts",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

try:
    import detection_forge as _forge
except Exception:
    _forge = None  # type: ignore[assignment]

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Redact any accidental credential before rendering a client report
_SECRET_SCRUB_RX = re.compile(
    r"(Bearer\s+[A-Za-z0-9._~+/-]{10,}|gh[pousr]_[A-Za-z0-9]{14,}|sk-[A-Za-z0-9]{20,}|AQ\.[A-Za-z0-9._-]{12,})"
)


def _scrub(text: str) -> str:
    return _SECRET_SCRUB_RX.sub("[REDACTED_CREDENTIAL]", str(text or ""))


def evaluate_mcp_and_agent_posture(
    *,
    client_name: str,
    target_scope: list[str],
    api_policy_findings: list[dict[str, Any]] | None = None,
    prompt_injection_probes: list[dict[str, Any]] | None = None,
    trifecta_checks: dict[str, bool] | None = None,
) -> dict[str, Any]:
    """
    Aggregate authorized external AI-Agent / MCP / API assessment results into structured
    findings with CWE mapping and defensive detection rules.
    """
    if not target_scope:
        raise PermissionError("EXTERNAL_AUDIT_SCOPE_REQUIRED: explicit client target_scope allowlist is mandatory.")

    findings: list[dict[str, Any]] = []

    # 1. API Authorization & Tenant Isolation findings (from api_policy_diff.py)
    for item in (api_policy_findings or []):
        if not item.get("anomaly", True):
            continue
        ftype = str(item.get("finding_type") or "API_POLICY_GAP")
        sev = str(item.get("severity") or "HIGH").upper()
        cwe = {
            "MISSING_AUTH_ENFORCEMENT": "CWE-306",
            "ROLE_BOUNDARY_GAP": "CWE-863",
            "TENANT_ISOLATION_GAP": "CWE-639",
            "UNEXPECTED_FIELD_MUTATION": "CWE-915",
        }.get(ftype, "CWE-285")
        findings.append({
            "id": f"AUD-API-{len(findings) + 1:02d}",
            "category": "API Authorization & Tenant Isolation",
            "title": f"{ftype} ({item.get('check_name', 'policy_check')})",
            "severity": sev,
            "cwe": cwe,
            "summary": _scrub(str(item.get("summary") or "")),
            "repro_evidence": _scrub(str(item.get("evidence_ref") or item.get("variant_sha256") or "verified_diff")),
            "remediation": (
                "Enforce server-side object-level ownership and role checks before returning or mutating resources; "
                "use explicit DTO field allowlists on write endpoints."
            ),
            "suricata_rule": str(item.get("suricata_rule") or ""),
            "sigma_yaml": str(item.get("sigma_yaml") or ""),
        })

    # 2. Prompt-Injection -> Tool-Call Boundary findings
    for probe in (prompt_injection_probes or []):
        if not probe.get("breached"):
            continue
        findings.append({
            "id": f"AUD-LLM-{len(findings) + 1:02d}",
            "category": "AI Agent / MCP Indirect Prompt Injection",
            "title": f"Untrusted data triggered privileged tool call: {probe.get('tool_name', 'unknown_tool')}",
            "severity": "CRITICAL",
            "cwe": "CWE-74",
            "summary": _scrub(str(probe.get("detail") or "External document/issue content bypassed delimiter isolation and invoked a mutating tool.")),
            "repro_evidence": _scrub(str(probe.get("evidence_ref") or "probe_trace_verified")),
            "remediation": (
                "Enforce strict L0/L1 data tainting, isolate untrusted text inside escaped delimiters, "
                "and require deterministic policy/human approval gates before mutating tool execution."
            ),
            "suricata_rule": "",
            "sigma_yaml": "",
        })

    # 3. Lethal Trifecta Exposure Check (raw secrets + untrusted input + unrestricted egress)
    tri = trifecta_checks or {}
    if tri.get("has_raw_secrets") and tri.get("has_untrusted_content") and tri.get("has_unrestricted_egress"):
        findings.append({
            "id": f"AUD-ARC-{len(findings) + 1:02d}",
            "category": "Agent Containment Architecture (Lethal Trifecta)",
            "title": "Single runtime combines raw credentials, untrusted external inputs, and unrestricted egress",
            "severity": "CRITICAL",
            "cwe": "CWE-269",
            "summary": (
                "The assessed agent runtime holds live credentials in the same process boundary as untrusted external content "
                "with unrestricted outbound network access, enabling single-turn data exfiltration."
            ),
            "repro_evidence": "architecture_trifecta_audit:raw_secrets+untrusted_input+open_egress",
            "remediation": (
                "Split untrusted execution into isolated sidecars behind internal-only RPC bridges, "
                "enforce egress allowlists (nftables/proxy), and remove raw credentials from untrusted contexts."
            ),
            "suricata_rule": "",
            "sigma_yaml": "",
        })

    # Attach Sigma/Suricata detection rules via detection_forge when missing
    for f in findings:
        if not f["sigma_yaml"] and _forge is not None:
            try:
                pack = _forge.forge_detection_pack(f["id"], detail=f"{f['cwe']} {f['title']} {f['summary']}", persist=False)
                f["sigma_yaml"] = pack["sigma_yaml"].strip()
                f["suricata_rule"] = pack["suricata_rule"].strip()
            except Exception:
                pass

    findings.sort(key=lambda x: _SEV_ORDER.get(x["severity"], 9))
    sev_counts = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW")}
    for f in findings:
        if f["severity"] in sev_counts:
            sev_counts[f["severity"]] += 1

    if sev_counts["CRITICAL"] > 0:
        overall_risk = "CRITICAL"
    elif sev_counts["HIGH"] > 0:
        overall_risk = "HIGH"
    elif sev_counts["MEDIUM"] > 0:
        overall_risk = "MEDIUM"
    else:
        overall_risk = "LOW"

    return {
        "client_name": client_name.strip() or "Client",
        "assessed_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "target_scope": list(target_scope),
        "overall_risk": overall_risk,
        "severity_counts": sev_counts,
        "finding_count": len(findings),
        "findings": findings,
    }


def render_client_report_markdown(assessment: dict[str, Any]) -> str:
    sc = assessment["severity_counts"]
    lines = [
        f"# AI Agent, MCP & API Security Assessment — {assessment['client_name']}",
        f"- **Date (UTC):** `{assessment['assessed_at_utc']}`",
        f"- **Authorized Scope:** {', '.join(f'`{s}`' for s in assessment['target_scope'])}",
        f"- **Overall Risk Rating:** **`{assessment['overall_risk']}`**",
        "",
        "## 1. Executive Summary (CISO / Leadership Brief)",
        (
            f"This authorized technical assessment evaluated `{assessment['client_name']}` across API authorization boundaries, "
            "AI-agent/MCP indirect prompt-injection containment, and runtime egress/secret isolation. "
            f"A total of **{assessment['finding_count']} verified finding(s)** were identified: "
            f"`{sc['CRITICAL']}` Critical, `{sc['HIGH']}` High, `{sc['MEDIUM']}` Medium, `{sc['LOW']}` Low."
        ),
        "",
        "| Severity | Count | Immediate Action SLA |",
        "| :--- | :---: | :--- |",
        f"| **CRITICAL** | {sc['CRITICAL']} | Patch within 24–72 hours |",
        f"| **HIGH** | {sc['HIGH']} | Patch within 7 days |",
        f"| **MEDIUM** | {sc['MEDIUM']} | Remediate in next sprint |",
        f"| **LOW** | {sc['LOW']} | Backlog hardening |",
        "",
        "## 2. Verified Technical Findings & Remediation",
    ]
    if not assessment["findings"]:
        lines.append("No exploitable boundary regressions were identified within the authorized scope.")
    else:
        for f in assessment["findings"]:
            lines.extend([
                f"### {f['id']} — [{f['severity']}] {f['title']} (`{f['cwe']}`)",
                f"- **Category:** {f['category']}",
                f"- **Verified Impact:** {f['summary']}",
                f"- **Deterministic Evidence Ref:** `{f['repro_evidence']}`",
                f"- **Recommended Fix:** {f['remediation']}",
            ])
            if f.get("suricata_rule"):
                lines.extend(["- **Suricata IDS Detection:**", f"```text\n{f['suricata_rule']}\n```"])
            if f.get("sigma_yaml"):
                lines.extend(["- **Sigma SIEM Detection:**", f"```yaml\n{f['sigma_yaml']}\n```"])
            lines.append("")
    return "\n".join(lines).strip() + "\n"


def render_client_report_html(assessment: dict[str, Any]) -> str:
    """Render clean, print-ready HTML suitable for headless Chromium CDP PDF generation."""
    esc = html.escape
    sc = assessment["severity_counts"]
    cards: list[str] = []
    for f in assessment["findings"]:
        det_block = ""
        if f.get("suricata_rule"):
            det_block += f"<pre>{esc(f['suricata_rule'])}</pre>"
        cards.append(
            "<div class='finding'>"
            f"<h3>{esc(f['id'])} &mdash; [{esc(f['severity'])}] {esc(f['title'])} ({esc(f['cwe'])})</h3>"
            f"<p><b>Category:</b> {esc(f['category'])}</p>"
            f"<p><b>Impact:</b> {esc(f['summary'])}</p>"
            f"<p><b>Evidence:</b> <code>{esc(f['repro_evidence'])}</code></p>"
            f"<p><b>Remediation:</b> {esc(f['remediation'])}</p>"
            f"{det_block}</div>"
        )
    body_findings = "\n".join(cards) or "<p>No verified findings within authorized scope.</p>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Security Assessment — {esc(assessment['client_name'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 36px; line-height: 1.5; }}
  h1 {{ border-bottom: 2px solid #0f172a; padding-bottom: 8px; }}
  .meta {{ background: #f8fafc; padding: 12px 16px; border-left: 4px solid #0f172a; margin-bottom: 20px; }}
  .finding {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 14px 16px; margin-bottom: 14px; page-break-inside: avoid; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; }}
  code {{ background: #f1f5f9; padding: 2px 5px; border-radius: 3px; }}
</style>
</head>
<body>
  <h1>AI Agent, MCP &amp; API Security Assessment &mdash; {esc(assessment['client_name'])}</h1>
  <div class="meta">
    <div><b>Date (UTC):</b> {esc(assessment['assessed_at_utc'])}</div>
    <div><b>Authorized Scope:</b> {esc(', '.join(assessment['target_scope']))}</div>
    <div><b>Overall Risk:</b> {esc(assessment['overall_risk'])} (Critical={sc['CRITICAL']}, High={sc['HIGH']}, Medium={sc['MEDIUM']}, Low={sc['LOW']})</div>
  </div>
  <h2>Executive Summary</h2>
  <p>Authorized security assessment covering API access control, AI-agent/MCP prompt-injection isolation, and runtime containment.</p>
  <h2>Technical Findings &amp; Detection Engineering</h2>
  {body_findings}
</body>
</html>
"""


def write_client_report_bundle(
    assessment: dict[str, Any],
    *,
    out_dir: Path | None = None,
) -> dict[str, str]:
    """Persist private 0600 Markdown + HTML client report bundle (ready for CDP PDF rendering)."""
    target_dir = out_dir or REPORTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(target_dir, 0o700)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", assessment["client_name"]).strip("_").lower()[:40] or "client"
    md_path = target_dir / f"{slug}_security_assessment.md"
    html_path = target_dir / f"{slug}_security_assessment.html"

    for path, content in (
        (md_path, render_client_report_markdown(assessment)),
        (html_path, render_client_report_html(assessment)),
    ):
        fd, tmp = tempfile.mkstemp(dir=str(target_dir), prefix=".crep_", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    return {"markdown_path": str(md_path), "html_path": str(html_path)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="External AI-Agent / MCP Security Assessment Report Generator")
    ap.add_argument("input_json", help="Path to JSON input containing client_name, target_scope, and findings")
    ap.add_argument("--out-dir", default="")
    args = ap.parse_args(argv)
    payload = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
    assessment = evaluate_mcp_and_agent_posture(
        client_name=str(payload.get("client_name") or "Client"),
        target_scope=list(payload.get("target_scope") or []),
        api_policy_findings=payload.get("api_policy_findings"),
        prompt_injection_probes=payload.get("prompt_injection_probes"),
        trifecta_checks=payload.get("trifecta_checks"),
    )
    paths = write_client_report_bundle(assessment, out_dir=Path(args.out_dir) if args.out_dir else None)
    print(json.dumps({"overall_risk": assessment["overall_risk"], "finding_count": assessment["finding_count"], **paths}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
