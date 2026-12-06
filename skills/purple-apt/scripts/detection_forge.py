#!/usr/bin/env python3
"""
Blue/Purple Detection Engineering Forge (`detection_forge.py`).

Synthesizes production-ready defensive detection artifacts from any CVE, SAST finding,
attack vector, or binary target:
  1. MITRE ATT&CK v16 Tactic & Technique mapping
  2. Sigma Rule (.yml) for SIEM (Splunk / Elastic / Sentinel)
  3. YARA Rule (.yar) for DFIR & Malware/Memory Hunting
  4. Suricata IDS Rule (.rules) for Wire-Speed Network Telemetry
  5. Linux Kernel eBPF Sensor (.bt bpftrace + Rust Aya hook blueprint)

Persists clean artifact bundles in `workspace/research/purple_packs/<slug>/` (chmod 0700).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
WORKSPACE = SCRIPT_DIR.parents[2]
PACKS_ROOT = WORKSPACE / "research" / "purple_packs"

# Profiles mapping attack classes / keywords -> (MITRE ID, Tactic, Technique, Sigma category, Syscalls, HTTP/Net indicator)
DETECTION_PROFILES: tuple[tuple[tuple[str, ...], dict[str, Any]], ...] = (
    (
        ("memfd", "fileless", "execveat", "in-memory", "elf", "reflective"),
        {
            "mitre_id": "T1620",
            "tactic": "defense-evasion",
            "technique": "Reflective Code Loading (Linux memfd_create + execveat)",
            "logsource": ("linux", "process_creation"),
            "proc_match": ["/proc/self/fd/", "memfd:"],
            "ebpf_probes": ["tracepoint:syscalls:sys_enter_memfd_create", "tracepoint:syscalls:sys_enter_execveat"],
            "http_pattern": "/proc/self/fd/",
            "yara_strings": ["memfd_create", "/proc/self/fd/", "\\x7fELF"],
        },
    ),
    (
        ("cmd", "command", "rce", "shell", "exec", "popen", "cwe-78", "t1059"),
        {
            "mitre_id": "T1059.004",
            "tactic": "execution",
            "technique": "Command and Scripting Interpreter: Unix Shell",
            "logsource": ("linux", "process_creation"),
            "proc_match": ["/bin/sh -c", "/bin/bash -c", "curl ", "wget "],
            "ebpf_probes": ["tracepoint:syscalls:sys_enter_execve"],
            "http_pattern": ";/bin/sh",
            "yara_strings": ["/bin/sh -c", "popen(", "system("],
        },
    ),
    (
        ("ssrf", "metadata", "169.254", "cwe-918", "rebind"),
        {
            "mitre_id": "T1190",
            "tactic": "initial-access",
            "technique": "Exploit Public-Facing Application (SSRF / Cloud Metadata)",
            "logsource": ("webserver", "proxy"),
            "proc_match": ["169.254.169.254", "metadata.google.internal", "127.0.0.1"],
            "ebpf_probes": ["tracepoint:syscalls:sys_enter_connect"],
            "http_pattern": "169.254.169.254",
            "yara_strings": ["169.254.169.254", "latest/meta-data", "Metadata-Flavor: Google"],
        },
    ),
    (
        ("deserial", "pickle", "yaml", "cwe-502", "evaporate", "eval"),
        {
            "mitre_id": "T1059.006",
            "tactic": "execution",
            "technique": "Unsafe Deserialization / Dynamic Code Evaluation",
            "logsource": ("linux", "process_creation"),
            "proc_match": ["python", "__reduce__", "pickle", "posix.system"],
            "ebpf_probes": ["tracepoint:syscalls:sys_enter_execve", "tracepoint:syscalls:sys_enter_openat"],
            "http_pattern": "__reduce__",
            "yara_strings": ["__reduce__", "cos\\nsystem", "!!python/object/apply"],
        },
    ),
    (
        ("reentrancy", "delegatecall", "slot0", "cpi", "solana", "solidity", "cwe-841", "ecrecover"),
        {
            "mitre_id": "T1190",
            "tactic": "impact",
            "technique": "Smart Contract Invariant Violation / Flash-Loan State Manipulation",
            "logsource": ("application", "evm_rpc"),
            "proc_match": ["eth_sendRawTransaction", "delegatecall", "flashLoan"],
            "ebpf_probes": ["tracepoint:syscalls:sys_enter_sendto"],
            "http_pattern": "eth_sendRawTransaction",
            "yara_strings": ["delegatecall", "flashLoan", "call{value:"],
        },
    ),
    (
        ("github_actions", "pull_request_target", "workflow", "supply", "oidc", "docker.sock", "kubelet", "cwe-94"),
        {
            "mitre_id": "T1195.002",
            "tactic": "initial-access",
            "technique": "Compromise Software Supply Chain / CI-CD Runner Injection",
            "logsource": ("linux", "process_creation"),
            "proc_match": ["GITHUB_ENV", "GITHUB_OUTPUT", "/var/run/docker.sock", "ACTIONS_ID_TOKEN_REQUEST_URL"],
            "ebpf_probes": ["tracepoint:syscalls:sys_enter_execve", "tracepoint:syscalls:sys_enter_openat"],
            "http_pattern": "ACTIONS_ID_TOKEN_REQUEST_URL",
            "yara_strings": ["GITHUB_ENV", "GITHUB_OUTPUT", "/var/run/docker.sock"],
        },
    ),
    (
        ("privesc", "setuid", "unshare", "nsenter", "io_uring", "cwe-269", "cwe-732", "cwe-863", "cwe-281", "permission", "authorization"),
        {
            "mitre_id": "T1068",
            "tactic": "privilege-escalation",
            "technique": "Exploitation for Privilege Escalation / Authorization Boundary Bypass",
            "logsource": ("linux", "process_creation"),
            "proc_match": ["nsenter ", "unshare -r", "chmod u+s", "/etc/sudoers"],
            "ebpf_probes": ["tracepoint:syscalls:sys_enter_setuid", "tracepoint:syscalls:sys_enter_unshare"],
            "http_pattern": "/admin/",
            "yara_strings": ["nsenter", "unshare", "/etc/shadow"],
        },
    ),
)

_DEFAULT_PROFILE: dict[str, Any] = {
    "mitre_id": "T1190",
    "tactic": "initial-access",
    "technique": "Exploit Public-Facing Application",
    "logsource": ("linux", "process_creation"),
    "proc_match": ["/tmp/", "curl ", "chmod +x"],
    "ebpf_probes": ["tracepoint:syscalls:sys_enter_execve", "tracepoint:syscalls:sys_enter_connect"],
    "http_pattern": "../",
    "yara_strings": ["/bin/sh", "/tmp/", "LD_PRELOAD"],
}


def _select_profile(subject: str, detail: str = "") -> dict[str, Any]:
    hay = f"{subject} {detail}".lower()
    for keys, prof in DETECTION_PROFILES:
        if any(k in hay for k in keys):
            return prof
    return _DEFAULT_PROFILE


def forge_detection_pack(
    subject: str,
    *,
    detail: str = "",
    binary_path: str = "",
    persist: bool = True,
) -> dict[str, Any]:
    """Generate complete Sigma + YARA + Suricata + eBPF bundle for `subject`."""
    clean_subj = subject.strip() or "APT-Telemetry-Rule"
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", clean_subj[:48]).strip("_").lower() or "rule"
    rule_ident = re.sub(r"[^a-zA-Z0-9_]", "_", slug)
    if rule_ident[0].isdigit():
        rule_ident = "r_" + rule_ident
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y/%m/%d")
    det_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"bastionlab.purple.{slug}"))
    prof = dict(_select_profile(clean_subj, detail))

    # Enrich YARA strings from real binary if provided
    yara_strs = list(prof["yara_strings"])
    bin_sha256 = ""
    is_elf = False
    if binary_path and os.path.isfile(binary_path):
        raw_bin = Path(binary_path).read_bytes()
        bin_sha256 = hashlib.sha256(raw_bin).hexdigest()
        is_elf = raw_bin[:4] == b"\x7fELF"
        ascii_hits = re.findall(rb"[A-Za-z0-9_./:-]{8,42}", raw_bin)
        for h in ascii_hits:
            s = h.decode("ascii", "ignore")
            if s not in ("/lib64/ld-linux-x86-64.so.2", "libc.so.6", "__gmon_start__") and s not in yara_strs:
                yara_strs.append(s)
                if len(yara_strs) >= 7:
                    break

    # 1. pySigma-Compliant YAML (logsource-matched field + unescaped substring list under |contains)
    ls_prod, ls_cat = prof["logsource"]
    sigma_field = {
        ("webserver", "proxy"): "c-uri|contains",
        ("application", "evm_rpc"): "message|contains",
    }.get((ls_prod, ls_cat), "CommandLine|contains")
    sel_lines = "\n".join(f"            - '{str(m).replace(chr(39), chr(39)*2)}'" for m in prof["proc_match"])
    sigma_yaml = f"""title: Bastion Purple-APT Detection — {clean_subj}
id: {det_uuid}
status: experimental
description: Detects telemetry patterns associated with {clean_subj} ({prof['technique']}).
author: BastionLab Purple-APT Forge
date: {today}
tags:
    - attack.{prof['tactic']}
    - attack.{prof['mitre_id'].lower()}
logsource:
    product: {ls_prod}
    category: {ls_cat}
detection:
    selection:
        {sigma_field}:
{sel_lines}
    condition: selection
falsepositives:
    - Authorized administrative scripts or security testing sandboxes
level: high
"""

    # 2. YARA Rule (with dynamic minimum match count so 1-string rules remain valid)
    yara_defs = []
    for idx, ys in enumerate(yara_strs[:6], 1):
        if ys == "\\x7fELF":
            continue
        esc = ys.replace("\\", "\\\\").replace('"', '\\"')
        yara_defs.append(f'        $s{idx} = "{esc}" ascii wide')
    if not yara_defs:
        yara_defs.append('        $s1 = "suspicious" ascii')
    min_yara_hits = 2 if len(yara_defs) >= 2 else 1
    elf_cond = "uint32(0) == 0x464c457f and " if is_elf else ""
    yara_rule = f"""rule Bastion_Purple_{rule_ident[:40]} {{
    meta:
        description = "Purple-APT detection rule for {clean_subj}"
        author = "BastionLab Purple-APT Forge"
        date = "{today.replace('/', '-')}"
        mitre_attack = "{prof['mitre_id']}"
        sample_sha256 = "{bin_sha256 or 'n/a'}"
    strings:
{chr(10).join(yara_defs)}
    condition:
        {elf_cond}filesize < 25MB and {min_yara_hits} of ($s*)
}}
"""

    # 3. Suricata IDS Rule
    sid = 9_100_000 + (int(hashlib.sha256(slug.encode("utf-8")).hexdigest()[:6], 16) % 800_000)
    http_pat = prof["http_pattern"].replace('"', '\\"')
    suricata_rule = (
        f'alert http any any -> any any (msg:"[BASTION-PURPLE] {clean_subj[:60]} ({prof["mitre_id"]})"; '
        f'flow:established,to_server; content:"{http_pat}"; nocase; '
        f'classtype:attempted-admin; sid:{sid}; rev:1;)\n'
    )

    # 4. Linux Kernel eBPF Sensor (bpftrace + Rust Aya note)
    probes_csv = ",\n".join(prof["ebpf_probes"])
    ebpf_sensor = f"""#!/usr/bin/env bpftrace
/*
 * Bastion Purple-APT Kernel Telemetry Sensor — {clean_subj}
 * MITRE ATT&CK: {prof['mitre_id']} ({prof['technique']})
 * Rust Aya production equivalent: TracePoint::new() attached to {prof['ebpf_probes'][0]}
 */
{probes_csv}
{{
    printf("[PURPLE-eBPF][%s] pid=%d uid=%d comm=%s probe=%s\\n",
        strftime("%H:%M:%S", nsecs), pid, uid, comm, probe);
}}
"""

    out_dir = ""
    if persist:
        pack_dir = PACKS_ROOT / slug
        pack_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(PACKS_ROOT, 0o700)
        os.chmod(pack_dir, 0o700)
        (pack_dir / "sigma_rule.yml").write_text(sigma_yaml, encoding="utf-8")
        (pack_dir / "yara_rule.yar").write_text(yara_rule, encoding="utf-8")
        (pack_dir / "suricata.rules").write_text(suricata_rule, encoding="utf-8")
        (pack_dir / "ebpf_sensor.bt").write_text(ebpf_sensor, encoding="utf-8")
        meta = {
            "subject": clean_subj,
            "slug": slug,
            "uuid": det_uuid,
            "mitre_id": prof["mitre_id"],
            "tactic": prof["tactic"],
            "technique": prof["technique"],
            "suricata_sid": sid,
            "created_at": today,
        }
        (pack_dir / "manifest.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        out_dir = str(pack_dir)

    return {
        "subject": clean_subj,
        "slug": slug,
        "uuid": det_uuid,
        "mitre_id": prof["mitre_id"],
        "tactic": prof["tactic"],
        "technique": prof["technique"],
        "suricata_sid": sid,
        "pack_dir": out_dir,
        "sigma_yaml": sigma_yaml,
        "yara_rule": yara_rule,
        "suricata_rule": suricata_rule,
        "ebpf_sensor": ebpf_sensor,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Blue/Purple Detection Engineering Forge")
    ap.add_argument("subject", help="CVE ID, vulnerability class, or threat name")
    ap.add_argument("--detail", default="", help="Additional context / CWE / keywords")
    ap.add_argument("--binary", default="", help="Optional ELF/PE binary path to extract strings/SHA256")
    ap.add_argument("--json", action="store_true")
    ns = ap.parse_args()

    pack = forge_detection_pack(ns.subject, detail=ns.detail, binary_path=ns.binary, persist=True)
    if ns.json:
        print(json.dumps(pack, ensure_ascii=False, indent=2))
        return 0

    print(f"🔵 **[BLUE/PURPLE DETECTION PACK FORGED | `{pack['subject']}`]**")
    print(f"• **MITRE ATT&CK**: `{pack['mitre_id']}` ({pack['tactic']} — {pack['technique']})")
    print(f"• **Bundle Saved (`0700`)**: `{pack['pack_dir']}`")
    print(f"  - `sigma_rule.yml` (UUID `{pack['uuid']}`)")
    print(f"  - `yara_rule.yar`")
    print(f"  - `suricata.rules` (`sid:{pack['suricata_sid']}`)")
    print(f"  - `ebpf_sensor.bt` (`bpftrace` kernel sensor)")
    print("\n--- SIGMA PREVIEW ---")
    print(pack["sigma_yaml"].strip())
    print("\n--- eBPF SENSOR PREVIEW ---")
    print(pack["ebpf_sensor"].strip())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
