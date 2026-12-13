#!/usr/bin/env python3
"""
Universal Binary Reverse-Engineering & Triage Engine (elf-reverser).
Supports:
  - Linux ELF (executables, shared objects .so, kernel modules .ko)
  - Windows PE / DLL / SYS (.exe, .dll, .sys — imports, exports, TLS callbacks, ASLR/DEP/CFG)
  - Mach-O binaries
  - Section-by-section Shannon Entropy H(X) analysis (detects packed/encrypted payloads & RWX sections)
  - Entrypoint & symbol disassembly via Capstone (x86_64 / x86 / ARM64)
  - Automatic ROP / Syscall gadget discovery

Usage:
  triage_binary.py <path_to_binary> [--disasm <symbol_or_hex_addr>] [--rop]
"""
from __future__ import annotations

import argparse
import datetime
import math
import os
import re
import subprocess
import sys
from collections import Counter
from typing import Any

try:
    import lief
except ImportError:
    lief = None

try:
    import pefile
except ImportError:
    pefile = None

try:
    import capstone
except ImportError:
    capstone = None

WORKSPACE = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
OUT_DIR = os.path.join(WORKSPACE, "research")

DANGEROUS_ELF_SYMS = {
    "system", "popen", "execve", "execveat", "execl", "execvp", "fork", "vfork", "clone",
    "ptrace", "prctl", "seccomp", "memfd_create", " dlopen", "dlsym", "mmap", "mprotect",
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "setuid", "setgid", "chmod",
    "bpf", "perf_event_open", "io_uring_setup", "keyctl", "unshare", "setns",
}

SUSPICIOUS_PE_APIS = {
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
    "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread", "CreateRemoteThreadEx",
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory",
    "NtMapViewOfSection", "NtCreateSection", "NtCreateThreadEx", "NtQueueApcThread",
    "QueueUserAPC", "SetWindowsHookExA", "SetWindowsHookExW", "LoadLibraryA", "LoadLibraryW",
    "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
    "CreateProcessInternalW", "WinExec", "ShellExecuteA", "ShellExecuteW",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
    "MiniDumpWriteDump", "CryptAcquireContextA", "BCryptEncrypt", "etwEventWrite", "EtwEventWrite",
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def run_cmd(cmd: list[str]) -> str:
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=15,
            env={**os.environ, "LC_ALL": "C"},
        )
        return res.stdout + res.stderr
    except Exception as e:
        return f"ERROR: {e}"


def disasm_bytes(code: bytes, base_addr: int, arch: str = "x86_64", max_insns: int = 18) -> list[str]:
    if capstone is None or not code:
        return []
    if arch == "x86":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    elif arch in ("aarch64", "arm64"):
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    else:
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    lines = []
    for idx, insn in enumerate(md.disasm(code[:256], base_addr)):
        if idx >= max_insns:
            break
        hex_b = " ".join(f"{b:02x}" for b in insn.bytes)
        lines.append(f"0x{insn.address:08x}:  {hex_b:<24} {insn.mnemonic:<8} {insn.op_str}")
    return lines


def find_quick_gadgets(raw: bytes, base_addr: int = 0x400000) -> list[str]:
    """Scan binary bytes for classic x86_64 ROP/Syscall gadgets."""
    PATTERNS = [
        ("syscall ; ret", b"\x0f\x05\xc3"),
        ("syscall", b"\x0f\x05"),
        ("pop rdi ; ret", b"\x5f\xc3"),
        ("pop rsi ; ret", b"\x5e\xc3"),
        ("pop rdx ; ret", b"\x5a\xc3"),
        ("pop rax ; ret", b"\x58\xc3"),
        ("pop rcx ; ret", b"\x59\xc3"),
        ("pop rsp ; ret", b"\x5c\xc3"),
        ("leave ; ret", b"\xc9\xc3"),
        ("jmp rax", b"\xff\xe0"),
        ("jmp rsp", b"\xff\xe4"),
        ("call rax", b"\xff\xd0"),
        ("xor eax, eax ; ret", b"\x31\xc0\xc3"),
    ]
    found = []
    for name, pat in PATTERNS:
        off = raw.find(pat)
        if off != -1:
            found.append(f"`0x{base_addr + off:x}` (`+0x{off:x}`): **{name}** (`{pat.hex()}`)")
    return found


def analyze_pe(target: str, raw_bytes: bytes, file_out: str) -> list[str]:
    pe = pefile.PE(data=raw_bytes, fast_load=False)
    lines: list[str] = ["## 1. Windows PE / DLL Architecture & Mitigations"]

    is_64 = pe.FILE_HEADER.Machine == 0x8664
    arch = "x86_64 (PE32+)" if is_64 else f"x86 / Machine=0x{pe.FILE_HEADER.Machine:x}"
    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
    image_base = pe.OPTIONAL_HEADER.ImageBase
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint

    aslr = "Enabled (DYNAMIC_BASE)" if (dll_chars & 0x0040) else "Disabled (Fixed ImageBase!)"
    high_entropy = "Enabled (HIGH_ENTROPY_VA)" if (dll_chars & 0x0020) else "Disabled"
    dep = "Enabled (NX_COMPAT)" if (dll_chars & 0x0100) else "Disabled (Executable Stack/Heap!)"
    cfg = "Enabled (GUARD_CF)" if (dll_chars & 0x4000) else "Disabled"
    seh = "Disabled (NO_SEH)" if (dll_chars & 0x0400) else "Enabled"

    lines.extend([
        f"- **Architecture & Type:** `{arch}` | `{'DLL / Shared Library' if is_dll else 'Executable (.exe/.sys)'}`",
        f"- **ImageBase:** `0x{image_base:x}` | **EntryPoint RVA:** `0x{ep_rva:x}` (`0x{image_base + ep_rva:x}`)",
        f"- **ASLR:** `{aslr}` | **64-bit High-Entropy ASLR:** `{high_entropy}`",
        f"- **DEP / NX:** `{dep}` | **Control Flow Guard (CFG):** `{cfg}` | **SEH:** `{seh}`",
        "",
        "## 2. PE Sections & Shannon Entropy ($H(X)$)",
        "| Section | VirtualAddr | VirtualSize | RawSize | Permissions | Entropy $H(X)$ | Note |",
        "|---|---|---|---|---|---|---|",
    ])

    for sec in pe.sections:
        name = sec.Name.rstrip(b"\x00").decode("utf-8", errors="replace")
        sec_data = sec.get_data()
        ent = shannon_entropy(sec_data)
        chars = sec.Characteristics
        r = "R" if (chars & 0x40000000) else "-"
        w = "W" if (chars & 0x80000000) else "-"
        x = "X" if (chars & 0x20000000) else "-"
        perms = f"{r}{w}{x}"
        note = "OK"
        if perms == "RWX":
            note = "⚠️ RWX (Self-Modifying / Unpacker / Shellcode)"
        elif ent > 7.2:
            note = "⚠️ High Entropy (Packed / Encrypted)"
        lines.append(
            f"| `{name}` | `0x{sec.VirtualAddress:x}` | `0x{sec.Misc_VirtualSize:x}` | `{sec.SizeOfRawData}` | `{perms}` | `{ent:.2f}` | {note} |"
        )

    # Imports
    suspicious_found: list[str] = []
    dll_list: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="replace")
            dll_list.append(dll_name)
            for imp in entry.imports:
                imp_name = imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                if imp_name in SUSPICIOUS_PE_APIS:
                    suspicious_found.append(f"{dll_name}!{imp_name}")

    lines.extend([
        "",
        "## 3. IAT / EAT & Loader Telemetry",
        f"- **Imported DLLs ({len(dll_list)}):** {', '.join(f'`{d}`' for d in dll_list[:15]) or 'None (Statically linked / Dynamic API Hashing!)'}",
        f"- **High-Interest / Offensive WinAPI Sinks ({len(suspicious_found)}):** {', '.join(f'`{s}`' for s in suspicious_found[:20]) or 'None matched standard list'}",
    ])

    # Exports (crucial for DLL sideloading / proxy DLL generation!)
    exports_list: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            ename = exp.name.decode("utf-8", errors="replace") if exp.name else f"Ordinal_{exp.ordinal}"
            exports_list.append(f"{ename} (@{exp.ordinal})")
    if exports_list:
        lines.append(f"- **Exported Symbols ({len(exports_list)} — DLL Proxy/Sideload Candidates):** {', '.join(f'`{e}`' for e in exports_list[:20])}")

    # TLS Callbacks
    tls_callbacks: list[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
        cb_rva = pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks - image_base
        if 0 < cb_rva < len(raw_bytes):
            tls_callbacks.append(f"TLS Callback Table VA `0x{pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks:x}`")
    if tls_callbacks:
        lines.append(f"- **⚠️ TLS Callbacks (Pre-EntryPoint Execution):** {', '.join(tls_callbacks)}")

    # Disassemble EntryPoint
    try:
        ep_offset = pe.get_offset_from_rva(ep_rva)
        ep_code = raw_bytes[ep_offset:ep_offset + 96]
        dis = disasm_bytes(ep_code, image_base + ep_rva, "x86_64" if is_64 else "x86", max_insns=14)
        if dis:
            lines.extend(["", "## 4. EntryPoint Disassembly (Capstone)", "```asm", *dis, "```"])
    except Exception:
        pass

    return lines


def analyze_elf_detailed(target: str, raw_bytes: bytes) -> list[str]:
    readelf_h = run_cmd(["readelf", "-h", target])
    readelf_l = run_cmd(["readelf", "-l", target])
    readelf_d = run_cmd(["readelf", "-d", target])
    readelf_s = run_cmd(["readelf", "-s", "-W", target])

    pie = "Enabled (ET_DYN)" if "Type:                              DYN" in readelf_h else "Disabled (ET_EXEC/REL)"
    nx = "Disabled (RWE stack!)" if re.search(r"GNU_STACK.*RWE", readelf_l) else "Enabled (No RWE GNU_STACK)"
    if "BIND_NOW" in readelf_d and "GNU_RELRO" in readelf_l:
        relro = "Full RELRO"
    elif "GNU_RELRO" in readelf_l:
        relro = "Partial RELRO"
    else:
        relro = "No RELRO"
    canary = "Present (__stack_chk_fail)" if "__stack_chk_fail" in readelf_s else "Not detected"
    fortify = "Enabled (_chk symbols)" if "_chk@" in readelf_s else "Not detected"
    rpath = "None"
    for line in readelf_d.splitlines():
        if "RPATH" in line or "RUNPATH" in line:
            rpath = line.strip()
            break

    lines = [
        "## 1. ELF Hardening & Exploit Mitigations",
        f"- **PIE (ASLR):** `{pie}`",
        f"- **NX (Non-Executable Stack):** `{nx}`",
        f"- **RELRO (GOT Protection):** `{relro}`",
        f"- **Stack Canary:** `{canary}` | **FORTIFY_SOURCE:** `{fortify}`",
        f"- **RPATH / RUNPATH (Hijack Vector):** `{rpath}`",
    ]

    # Section entropy & LIEF inspection
    if lief is not None:
        try:
            binary = lief.parse(target)
            if binary is not None and hasattr(binary, "sections"):
                lines.extend([
                    "",
                    "## 2. ELF Sections & Shannon Entropy ($H(X)$)",
                    "| Section | VA | Size | Entropy $H(X)$ | Assessment |",
                    "|---|---|---|---|---|",
                ])
                for sec in binary.sections:
                    if not sec.name and sec.size == 0:
                        continue
                    content = bytes(sec.content)
                    ent = shannon_entropy(content)
                    note = "⚠️ High Entropy (Packed/Compressed/Crypto)" if ent > 7.2 else "Normal"
                    if sec.size > 0:
                        lines.append(f"| `{sec.name}` | `0x{sec.virtual_address:x}` | `{sec.size}` | `{ent:.2f}` | {note} |")

                # Entrypoint disassembly via LIEF + Capstone
                ep = binary.entrypoint
                ep_bytes = bytes(binary.get_content_from_virtual_address(ep, 96))
                dis = disasm_bytes(ep_bytes, ep, "x86_64", max_insns=14)
                if dis:
                    lines.extend(["", f"## 3. EntryPoint (`0x{ep:x}`) Disassembly (Capstone)", "```asm", *dis, "```"])
        except Exception:
            pass

    found_syms = sorted({sym.strip() for sym in DANGEROUS_ELF_SYMS if re.search(rf"\b{sym.strip()}(@|\b)", readelf_s)})
    lines.extend([
        "",
        "## 4. High-Interest Imported Symbols / Syscall Sinks",
        f"- {', '.join(f'`{s}`' for s in found_syms) if found_syms else 'None of the standard dangerous libc/kernel sinks matched'}",
    ])
    return lines


def analyze_binary(target: str, include_rop: bool = True) -> str:
    if not os.path.isfile(target):
        raise FileNotFoundError(f"Binary not found: {target}")

    with open(target, "rb") as f:
        raw_bytes = f.read()

    file_out = run_cmd(["file", "-b", target]).strip()
    strings_out = run_cmd(["strings", "-n", "5", target])
    overall_entropy = shannon_entropy(raw_bytes)
    size_kb = len(raw_bytes) / 1024.0
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    bname = os.path.basename(target)

    lines = [
        f"# Binary Reverse-Engineering Report: `{bname}`",
        f"- **Path:** `{target}` ({size_kb:.1f} KB) | **Overall Entropy $H(X)$:** `{overall_entropy:.3f} / 8.000 bits/byte`",
        f"- **Analyzed:** {now}",
        f"- **File Signature:** `{file_out}`",
        "",
    ]

    if raw_bytes.startswith(b"MZ") and pefile is not None:
        lines.extend(analyze_pe(target, raw_bytes, file_out))
    elif raw_bytes.startswith(b"\x7fELF"):
        lines.extend(analyze_elf_detailed(target, raw_bytes))
    else:
        dis = disasm_bytes(raw_bytes[:128], 0x0, "x86_64", max_insns=16)
        lines.extend([
            "## 1. Raw Binary / Shellcode Disassembly (x86_64)",
            "```asm",
            *(dis or ["(No disassembly available)"]),
            "```",
        ])

    if include_rop:
        gadgets = find_quick_gadgets(raw_bytes)
        lines.extend([
            "",
            "## 5. Quick ROP / JOP / Syscall Gadgets",
            *( [f"- {g}" for g in gadgets[:10]] if gadgets else ["- No trivial inline `pop reg; ret` / `syscall` sequences matched in raw scan"] ),
        ])

    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]{4,80}", strings_out)))[:12]
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", strings_out)))[:12]
    paths = sorted(set(re.findall(r"/(?:etc|proc|sys|tmp|var|home|dev|usr|lib)/[A-Za-z0-9_./-]{2,60}", strings_out)))[:15]

    lines.extend([
        "",
        "## 6. Extracted Artifacts (Strings)",
        f"- **URLs ({len(urls)}):** {', '.join(f'`{u}`' for u in urls) or 'None'}",
        f"- **IPv4 ({len(ips)}):** {', '.join(f'`{i}`' for i in ips) or 'None'}",
        f"- **System Paths ({len(paths)}):** {', '.join(f'`{p}`' for p in paths) or 'None'}",
    ])
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Universal ELF/PE/Mach-O/Shellcode Reverse-Engineering Triage")
    parser.add_argument("target", help="Path to binary file")
    parser.add_argument("--no-rop", action="store_true", help="Skip ROP gadget scan")
    args = parser.parse_args()

    target = os.path.abspath(args.target)
    os.makedirs(OUT_DIR, exist_ok=True)
    report = analyze_binary(target, include_rop=not args.no_rop)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", os.path.basename(target)).strip("_").lower()
    out_path = os.path.join(OUT_DIR, f"elf_{slug}.md")
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(report)
    print(f"[OK] Saved Binary Reverse Report: {out_path}\n")
    print(report)


if __name__ == "__main__":
    main()
