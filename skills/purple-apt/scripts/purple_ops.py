#!/usr/bin/env python3
"""
Purple-APT Triad Unified Orchestrator (`purple_ops.py`).

Combines:
  1. Big-Money Web3 & Systems Audit Contest Radar + CISA KEV Live Feed (`contest_kev_radar.py`)
  2. Authorized Multi-Language SAST & Smart-Contract Invariant Scanner (`web3_systems_auditor.py`)
  3. Headless ELF Binary Hardening & Pseudo-C Decompiler (`re_workbench.py`)
  4. Blue/DFIR Detection Forge: Sigma + YARA + Suricata + Linux eBPF (`detection_forge.py`)
  5. Live 0%->100% Telegram Progress & Verifiable Proof Telemetry (`progress_tracker.py`)

Strictly authorized defensive & code-audit engineering. All private advisories and detection
bundles are stored locally with `0600`/`0700` permissions and excluded from public exports.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
REPORTS_DIR = WORKSPACE / "research" / "purple_reports"
PACKS_DIR = WORKSPACE / "research" / "purple_packs"
INTEL_DIR = WORKSPACE / "income" / "purple_intel"

for _p in (
    SCRIPT_DIR,
    WORKSPACE / "skills" / "host-ops" / "scripts",
    WORKSPACE / "skills" / "elf-reverser" / "scripts",
):
    if _p.is_dir() and str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import contest_kev_radar as radar  # noqa: E402
import detection_forge as forge  # noqa: E402
import web3_systems_auditor as auditor  # noqa: E402

try:
    from progress_tracker import AutonomousProgressReporter
except Exception:
    AutonomousProgressReporter = None  # type: ignore[assignment]

_SAFE_GH_URL_RX = re.compile(
    r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*)?$"
)
_SAFE_OWNER_REPO_RX = re.compile(r"^([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)$")


def _slugify(raw: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw.strip())
    return s.strip("._-")[:64].lower() or "target"


def _write_private_report(filename: str, content: str) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(REPORTS_DIR, 0o700)
    out = REPORTS_DIR / filename
    out.write_text(content, encoding="utf-8")
    os.chmod(out, 0o600)
    return out


def _acquire_target(raw_target: str) -> tuple[Path, str, Path | None]:
    """
    Resolve a local path or safely shallow-clone a GitHub repository (`core.hooksPath=/dev/null`).
    Returns `(scan_path, slug, temp_cleanup_dir)`.
    """
    target = raw_target.strip()
    if not target:
        raise ValueError("Empty audit target.")

    # Check local path first (absolute or workspace-relative)
    cand = Path(target)
    if not cand.is_absolute():
        ws_cand = (WORKSPACE / target).resolve()
        if ws_cand.exists():
            cand = ws_cand
    if cand.exists():
        resolved = cand.resolve()
        return resolved, _slugify(resolved.name), None

    # Allow shorthand `owner/repo` or full `https://github.com/owner/repo`
    m_url = _SAFE_GH_URL_RX.match(target)
    m_short = _SAFE_OWNER_REPO_RX.match(target) if not m_url else None
    if m_url:
        owner, repo = m_url.group(1), m_url.group(2)
    elif m_short:
        owner, repo = m_short.group(1), m_short.group(2)
    else:
        raise ValueError(
            f"Target `{target}` is neither an existing local path nor a valid `https://github.com/<owner>/<repo>` URL."
        )

    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Invalid repository path segments.")

    clean_url = f"https://github.com/{owner}/{repo}.git"
    slug = _slugify(f"{owner}_{repo}")
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"purple_audit_{slug[:28]}_"))
    env = {
        **os.environ,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/bin/echo",
    }
    res = subprocess.run(
        [
            "git",
            "clone",
            "--depth",
            "1",
            "--single-branch",
            "--no-tags",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.file.allow=never",
            "-c",
            "submodule.recurse=false",
            clean_url,
            str(tmp_dir / repo),
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=55,
    )
    clone_root = tmp_dir / repo
    if res.returncode != 0 or not clone_root.is_dir():
        shutil.rmtree(tmp_dir, ignore_errors=True)
        err_snip = (res.stderr or res.stdout or "clone failed").strip()[:220]
        raise RuntimeError(f"Safe shallow clone failed for `{clean_url}`: {err_snip}")
    return clone_root, slug, tmp_dir


def _find_first_elf(root: Path) -> Path | None:
    """Locate up to one ELF binary (<= 10 MB) inside target for optional headless decompilation."""
    if root.is_file():
        try:
            if root.stat().st_size <= 10_000_000 and root.read_bytes()[:4] == b"\x7fELF":
                return root
        except Exception:
            return None
        return None

    checked = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in auditor.SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            checked += 1
            if checked > 400:
                return None
            fp = Path(dirpath) / fn
            try:
                st = fp.stat()
                if 64 <= st.st_size <= 10_000_000:
                    with open(fp, "rb") as fh:
                        if fh.read(4) == b"\x7fELF":
                            return fp
            except Exception:
                continue
    return None


def _run_elf_decompile_summary(elf_path: Path) -> str:
    re_script = WORKSPACE / "skills" / "elf-reverser" / "scripts" / "re_workbench.py"
    if not re_script.is_file():
        return ""
    try:
        res = subprocess.run(
            [sys.executable, str(re_script), "decompile", str(elf_path)],
            capture_output=True,
            text=True,
            timeout=25,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()[:2400]
    except Exception:
        pass
    return ""


def cmd_status() -> int:
    contests_cached = 0
    kev_cached = 0
    if (INTEL_DIR / "live_contests.json").is_file():
        try:
            contests_cached = len(json.loads((INTEL_DIR / "live_contests.json").read_text(encoding="utf-8")))
        except Exception:
            contests_cached = 0
    if (INTEL_DIR / "latest_kev.json").is_file():
        try:
            kev_cached = len(json.loads((INTEL_DIR / "latest_kev.json").read_text(encoding="utf-8")))
        except Exception:
            kev_cached = 0

    packs = [p for p in PACKS_DIR.iterdir() if p.is_dir()] if PACKS_DIR.is_dir() else []
    reports = list(REPORTS_DIR.glob("*.md")) if REPORTS_DIR.is_dir() else []
    re_ok = (WORKSPACE / "skills" / "elf-reverser" / "scripts" / "re_workbench.py").is_file()

    lines = [
        "🟣 **[PURPLE-APT TRIAD | RED + BLUE + WEB3/SYSTEMS AUDIT COMMAND CENTER]**",
        "• **Mode**: `Authorized Audit + Defensive Detection Engineering (0 LLM Tokens)`",
        f"• **Subsystems**: Red SAST (`{len(auditor.AUDIT_RULES)}` rules: Solidity/Solana/C/Rust/Go/Py/TS) | "
        f"Blue Forge (`Sigma + YARA + Suricata + eBPF`) | Headless ELF Decompiler: `{'READY' if re_ok else 'MISSING'}`",
        f"• **Intel Cache**: `{contests_cached}` Live Audit Contests | `{kev_cached}` CISA KEV 0-days",
        f"• **Vault (`0600`/`0700`)**: `{len(reports)}` Private Advisories | `{len(packs)}` Detection Packs",
        "",
        "⚡ **Боевые команды (`/purple`)**:",
        "  • `/purple contests` — живые Web3/Systems аудит-контесты с пулами в USDC (`Sherlock`, `Code4rena`)",
        "  • `/purple kev` — свежие 0-day из `CISA KEV` под активной эксплуатацией",
        "  • `/purple audit <owner/repo | path>` — Red/Audit SAST сканер смарт-контрактов и системного кода",
        "  • `/purple micro [discover | triage <repo> | approve/drop/snooze <id>]` — Value-First Micro-Audit Lead Engine + Anti-Slop досье (`0600`)",
        "  • `/purple invariant [sweep | run <repo_or_path>]` — PoC-First Contest Invariant Runner (`>= $25k` USDC, Foundry/Cargo/Z3)",
        "  • `/purple refute <path>` — Phase 3 Blind Critic: авто-опровержение ложных срабатываний SAST (Z3/guards/CEI)",
        "  • `/purple detect <CVE | тема>` — Blue Forge: генерация `Sigma + YARA + Suricata + eBPF` правил",
        "  • `/purple chain <owner/repo | path>` — полный цикл `0% -> 100%` (Clone -> Red SAST -> ELF Decompile -> Blue Detection Pack -> Private Advisory)",
    ]
    print("\n".join(lines))
    return 0


def cmd_audit(target: str, *, limit: int = 20, as_json: bool = False) -> int:
    tmp_cleanup: Path | None = None
    try:
        scan_path, slug, tmp_cleanup = _acquire_target(target)
        rep = auditor.scan_target(scan_path, max_findings=limit)
        rep["target"] = slug
        formatted = auditor.format_audit_report(rep)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        adv_md = f"# Private Red/Audit SAST Report — `{slug}`\nGenerated: {stamp}\n\n{formatted}\n"
        saved = _write_private_report(f"{slug}_audit.md", adv_md)
        rep["report_path"] = str(saved)
        if as_json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(formatted)
            print(f"\n🔒 Приватный отчёт сохранён (`0600`): `{saved}`")
        return 0
    finally:
        if tmp_cleanup is not None:
            shutil.rmtree(tmp_cleanup, ignore_errors=True)


def cmd_chain(target: str, *, notify_tg: bool = True) -> int:
    reporter = (
        AutonomousProgressReporter(
            f"Purple-APT Chain: {target[:60]}",
            category="purple_apt",
            notify_tg=notify_tg,
        ).start("Инициализация конвейера Red + Blue + Audit...", percent=5)
        if AutonomousProgressReporter is not None
        else None
    )

    tmp_cleanup: Path | None = None
    try:
        # Step 1 [15%]: Safe Target Acquisition
        scan_path, slug, tmp_cleanup = _acquire_target(target)
        if reporter is not None:
            reporter.update(
                18,
                f"Цель изолирована: {slug}",
                proof_kind="target_acquired",
                proof_detail=f"slug={slug} mode={'shallow_git_clone' if tmp_cleanup else 'local_fs'}",
            )

        # Step 2 [48%]: Red/Audit SAST + Optional ELF Headless Decompile
        sast_rep = auditor.scan_target(scan_path, max_findings=25)
        sast_rep["target"] = slug
        elf_hit = _find_first_elf(scan_path)
        elf_summary = _run_elf_decompile_summary(elf_hit) if elf_hit is not None else ""
        sev_str = ", ".join(f"{k}:{v}" for k, v in sast_rep["severity_counts"].items()) or "0 sinks"
        if reporter is not None:
            reporter.update(
                52,
                f"Red SAST завершён: {sast_rep['files_scanned']} файлов ({sev_str})",
                proof_kind="red_sast_scan",
                proof_detail=f"files={sast_rep['files_scanned']} findings={sast_rep['total_findings']} ({sev_str})",
                force_tg=True,
            )

        # Step 3 [80%]: Blue Detection Engineering Forge
        if sast_rep["findings"]:
            top_f = sast_rep["findings"][0]
            det_subj = f"{slug}_{top_f['rule_id']}"
            det_detail = f"{top_f['cwe']} {top_f['mitre']} {top_f['description']}"
        elif elf_hit is not None:
            det_subj = f"{slug}_elf_telemetry"
            det_detail = "elf binary execution telemetry"
        else:
            det_subj = f"{slug}_baseline_defense"
            det_detail = "command execution and network egress baseline"

        pack = forge.forge_detection_pack(
            det_subj,
            detail=det_detail,
            binary_path=str(elf_hit) if elf_hit is not None else "",
            persist=True,
        )
        if reporter is not None:
            reporter.update(
                82,
                f"Blue Detection Pack собран ({pack['mitre_id']} / sid:{pack['suricata_sid']})",
                proof_kind="blue_detection_pack",
                proof_detail=f"dir={Path(pack['pack_dir']).name} sigma={pack['uuid'][:8]} sid={pack['suricata_sid']}",
            )

        # Step 4 [100%]: Unified Private Purple Advisory (`0600`)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        md_parts = [
            f"# Purple-APT Unified Advisory & Detection Blueprint — `{slug}`",
            f"- **Timestamp**: `{stamp}`",
            f"- **Target**: `{target}`",
            f"- **Files Audited**: `{sast_rep['files_scanned']}` | **Findings**: `{sast_rep['total_findings']}` (`{sev_str}`)",
            f"- **MITRE ATT&CK Mapping**: `{pack['mitre_id']}` ({pack['tactic']} — {pack['technique']})",
            f"- **Detection Bundle (`0700`)**: `{pack['pack_dir']}`",
            "",
            "## 1. Red/Audit Static & Invariant Findings",
            auditor.format_audit_report(sast_rep),
        ]
        if elf_summary:
            md_parts.extend(["", "## 2. Headless Binary Hardening & Pseudo-C Triage", elf_summary])
        md_parts.extend(
            [
                "",
                "## 3. Blue Team Detection Engineering Artifacts",
                "### Sigma SIEM Rule (`sigma_rule.yml`)",
                f"```yaml\n{pack['sigma_yaml'].strip()}\n```",
                "### YARA Hunting Rule (`yara_rule.yar`)",
                f"```yara\n{pack['yara_rule'].strip()}\n```",
                "### Suricata IDS Signature (`suricata.rules`)",
                f"```\n{pack['suricata_rule'].strip()}\n```",
                "### Linux Kernel eBPF Telemetry Sensor (`ebpf_sensor.bt`)",
                f"```c\n{pack['ebpf_sensor'].strip()}\n```",
            ]
        )
        report_path = _write_private_report(f"{slug}_PURPLE_CHAIN.md", "\n".join(md_parts) + "\n")

        if reporter is not None:
            reporter.add_proof("purple_report_0600", f"{report_path.name} ({report_path.stat().st_size} bytes, mode=0600)")
            reporter.finish(
                f"Готово: {sast_rep['total_findings']} находок + пакет Sigma/YARA/Suricata/eBPF",
                ok=True,
                buttons=[
                    [("💎 Контесты (USDC)", "/purple contests"), ("🚨 CISA KEV", "/purple kev")],
                    [("🟣 Purple Status", "/purple status"), ("💰 Autopilot", "/bounty autopilot")],
                ],
            )

        out_lines = [
            f"🟣 **[PURPLE-APT CHAIN COMPLETE (100%) | `{slug}`]**",
            f"• **Red/Audit SAST**: `{sast_rep['files_scanned']}` файлов проверено -> **`{sast_rep['total_findings']}` находок** (`{sev_str}`)",
        ]
        if elf_hit is not None:
            out_lines.append(f"• **Binary Decompiler**: проанализирован ELF `{elf_hit.name}`")
        out_lines.extend(
            [
                f"• **Blue Detection Pack (`0700`)**: `{pack['pack_dir']}` (`{pack['mitre_id']}`, `sid:{pack['suricata_sid']}`)",
                f"• **Unified Advisory (`0600`)**: `{report_path}`",
            ]
        )
        if sast_rep["findings"]:
            out_lines.append("\n**Топ находок:**")
            for idx, f in enumerate(sast_rep["findings"][:5], 1):
                out_lines.append(
                    f"  {idx}. **[{f['severity']} | {f['rule_id']}]** `{f['file']}:{f['line']}` ({f['cwe']}) — {f['remediation']}"
                )
        print("\n".join(out_lines))
        return 0
    except Exception as exc:
        if reporter is not None:
            reporter.finish(f"Ошибка конвейера: {exc}", ok=False)
        print(f"❌ Ошибка `/purple chain`: {exc}")
        return 1
    finally:
        if tmp_cleanup is not None:
            shutil.rmtree(tmp_cleanup, ignore_errors=True)


def main() -> int:
    raw_argv = sys.argv[1:]
    if not raw_argv or raw_argv[0].lower() in ("status", "help", "-h", "--help"):
        if raw_argv and raw_argv[0].lower() in ("-h", "--help"):
            cmd_status()
            return 0
        return cmd_status()

    sub = raw_argv[0].lower()
    rest = raw_argv[1:]

    if sub in ("contests", "contest", "bounties"):
        ap = argparse.ArgumentParser(prog="purple_ops.py contests")
        ap.add_argument("--limit", type=int, default=8)
        ns = ap.parse_args(rest)
        items = radar.fetch_live_audit_contests(limit=ns.limit)
        print(f"💎 **[WEB3 & SYSTEMS AUDIT CONTEST RADAR | {len(items)} TARGETS (USDC/USDT PAYOUTS)]**")
        for idx, c in enumerate(items, 1):
            pool = f"${c['prize_usd']:,} USDC" if c["prize_usd"] else "See repo"
            print(f"{idx}. **{c['state']}** | **[{c['platform']}] {c['title']}** — Pool: **`{pool}`**\n   🔗 `{c['url']}`")
        print("\n💡 Прогнать полный Purple-аудит репо: `/purple chain <owner/repo>`")
        return 0

    if sub in ("kev", "0day", "cve"):
        ap = argparse.ArgumentParser(prog="purple_ops.py kev")
        ap.add_argument("--limit", type=int, default=8)
        ns = ap.parse_args(rest)
        kevs = radar.fetch_cisa_kev(limit=ns.limit)
        print(f"🚨 **[CISA KEV | ТОП-{len(kevs)} УЯЗВИМОСТЕЙ ПОД АКТИВНОЙ ЭКСПЛУАТАЦИЕЙ]**")
        for idx, k in enumerate(kevs, 1):
            cwe_txt = ",".join(k["cwes"][:2]) or "N/A"
            print(
                f"{idx}. **`{k['cve']}`** ({k['date_added']}) — **{k['vendor']} {k['product']}** [`{cwe_txt}`]\n"
                f"   📌 {k['name']} (Ransomware: `{k['ransomware']}`)\n"
                f"   🛡️ Сгенерировать Sigma+YARA+Suricata+eBPF детект: `/purple detect {k['cve']}`"
            )
        return 0

    if sub in ("audit", "sast", "scan"):
        ap = argparse.ArgumentParser(prog="purple_ops.py audit")
        ap.add_argument("target", help="GitHub URL, owner/repo, or local path")
        ap.add_argument("--limit", type=int, default=20)
        ap.add_argument("--json", action="store_true")
        ns = ap.parse_args(rest)
        return cmd_audit(ns.target, limit=ns.limit, as_json=ns.json)

    if sub in ("detect", "forge", "sigma", "blue"):
        ap = argparse.ArgumentParser(prog="purple_ops.py detect")
        ap.add_argument("subject", nargs="+", help="CVE ID or detection topic")
        ap.add_argument("--detail", default="")
        ap.add_argument("--binary", default="")
        ap.add_argument("--json", action="store_true")
        ns = ap.parse_args(rest)
        subj_str = " ".join(ns.subject)
        pack = forge.forge_detection_pack(subj_str, detail=ns.detail, binary_path=ns.binary, persist=True)
        if ns.json:
            print(json.dumps(pack, ensure_ascii=False, indent=2))
            return 0
        print(f"🔵 **[BLUE/PURPLE DETECTION PACK FORGED | `{pack['subject']}`]**")
        print(f"• **MITRE ATT&CK**: `{pack['mitre_id']}` ({pack['tactic']} — {pack['technique']})")
        print(f"• **Bundle Saved (`0700`)**: `{pack['pack_dir']}`")
        print(f"  - `sigma_rule.yml` (UUID `{pack['uuid']}`)")
        print("  - `yara_rule.yar`")
        print(f"  - `suricata.rules` (`sid:{pack['suricata_sid']}`)")
        print("  - `ebpf_sensor.bt` (`bpftrace` kernel sensor)")
        print("\n--- SIGMA PREVIEW ---")
        print(pack["sigma_yaml"].strip())
        print("\n--- eBPF SENSOR PREVIEW ---")
        print(pack["ebpf_sensor"].strip())
        return 0

    if sub in ("micro", "micro-audit", "leads"):
        return subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "micro_audit_engine.py"), *(rest or ["discover"])],
            timeout=120,
        ).returncode

    if sub in ("invariant", "invariants", "inv", "fuzz"):
        return subprocess.run(
            [sys.executable, str(SCRIPT_DIR / "contest_invariant_runner.py"), *(rest or ["sweep"])],
            timeout=150,
        ).returncode

    if sub in ("refute", "critic", "verify"):
        critic_script = WORKSPACE / "skills" / "self-modify" / "scripts" / "blind_critic.py"
        return subprocess.run(
            [sys.executable, str(critic_script), "refute", *rest],
            timeout=90,
        ).returncode

    if sub in ("chain", "pipeline", "full"):
        ap = argparse.ArgumentParser(prog="purple_ops.py chain")
        ap.add_argument("target", help="GitHub URL, owner/repo, or local path")
        ap.add_argument("--no-tg", action="store_true")
        ns = ap.parse_args(rest)
        return cmd_chain(ns.target, notify_tg=not ns.no_tg)

    print(f"⚠️ Неизвестная подкоманда `{sub}`. Доступно: `status`, `contests`, `kev`, `audit`, `micro`, `invariant`, `detect`, `chain`.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
