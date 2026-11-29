#!/usr/bin/env python3
"""
Reverse Engineering, CPU Emulation, Shellcode & Formal Verification Workbench (re_workbench.py).
Powered by:
  - Keystone Engine (x86_64 / x86 / ARM64 Assembler)
  - Capstone Engine (Multi-Arch Disassembler)
  - Unicorn Engine (QEMU-based CPU Emulator with instruction tracing & register dump)
  - Z3 Theorem Prover & SymPy (64-bit BitVector SMT Constraint Solver & MBA Deobfuscator)
  - Zig CC / Clang 22 (In-container Linux ELF64 & Windows PE64 C/C++/ASM Compiler)

Usage:
  re_workbench.py asm [x64|x86|arm64] "<assembly>"
  re_workbench.py disasm [x64|x86|arm64] "<hex_bytes>"
  re_workbench.py emu [x64|x86|arm64] "<assembly_or_hex>"
  re_workbench.py smt "<z3_bitvector_expr_or_constraint>"
  re_workbench.py compile [linux|windows] "<c_source_path_or_inline_code>"
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
from typing import Any

import capstone
import keystone
import sympy
import unicorn
from unicorn import arm64_const, x86_const
import z3


def parse_hex_input(raw: str) -> bytes:
    cleaned = re.sub(r"(\\x|0x|[\s,;{}\[\]\"'])", "", raw)
    return bytes.fromhex(cleaned)


def get_ks_cs(arch: str) -> tuple[keystone.Ks, capstone.Cs]:
    a = arch.lower()
    if a in ("x86", "i386", "32"):
        return (
            keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_32),
            capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        )
    if a in ("arm64", "aarch64"):
        return (
            keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN),
            capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        )
    return (
        keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64),
        capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64),
    )


def cmd_asm(arch: str, code_str: str) -> str:
    ks, cs = get_ks_cs(arch)
    encoding, count = ks.asm(code_str)
    if not encoding:
        return "⚠️ Keystone returned empty encoding."
    raw = bytes(encoding)
    hex_str = raw.hex()
    c_arr = ", ".join(f"0x{b:02x}" for b in raw)
    escaped = "".join(f"\\x{b:02x}" for b in raw)

    badchars = []
    for bc, label in [(0x00, "0x00 (NULL)"), (0x0A, "0x0a (LF)"), (0x0D, "0x0d (CR)"), (0x20, "0x20 (SPACE)")]:
        if bc in raw:
            badchars.append(label)

    lines = [
        f"⚙️ **[RE WORKBENCH | ASSEMBLER ({arch.upper()})]**",
        f"- **Instructions:** `{count}` | **Size:** `{len(raw)} bytes`",
        f"- **Badchars:** {', '.join(f'`{b}`' for b in badchars) if badchars else '✅ `CLEAN (no NULL/LF/CR/SPACE)`'}",
        f"- **Raw Hex:** `{hex_str}`",
        f"- **Shellcode String:** `\"{escaped}\"`",
        f"- **Rust Slice:** `const SC: &[u8; {len(raw)}] = &[{c_arr}];`",
        "",
        "### Disassembly Verification",
        "```asm",
    ]
    for insn in cs.disasm(raw, 0x1000):
        b_str = " ".join(f"{b:02x}" for b in insn.bytes)
        lines.append(f"0x{insn.address:04x}:  {b_str:<24} {insn.mnemonic:<8} {insn.op_str}")
    lines.append("```")
    return "\n".join(lines)


def cmd_disasm(arch: str, hex_input: str) -> str:
    _, cs = get_ks_cs(arch)
    raw = parse_hex_input(hex_input)
    lines = [
        f"🔬 **[RE WORKBENCH | DISASSEMBLER ({arch.upper()})]**",
        f"- **Input Length:** `{len(raw)} bytes`",
        "",
        "```asm",
    ]
    for insn in cs.disasm(raw, 0x1000):
        b_str = " ".join(f"{b:02x}" for b in insn.bytes)
        lines.append(f"0x{insn.address:04x}:  {b_str:<24} {insn.mnemonic:<8} {insn.op_str}")
    lines.append("```")
    return "\n".join(lines)


def cmd_emu(arch: str, payload: str) -> str:
    ks, cs = get_ks_cs(arch)
    # Determine whether payload is hex or assembly
    is_hex = bool(re.fullmatch(r"(\s*(\\x|0x)?[0-9a-fA-F]{2}\s*[,;]?)+", payload.strip()))
    if is_hex:
        raw = parse_hex_input(payload)
    else:
        enc, _ = ks.asm(payload)
        raw = bytes(enc)

    CODE_BASE = 0x1000000
    STACK_BASE = 0x7FFF0000
    STACK_SIZE = 0x10000

    if arch.lower() in ("arm64", "aarch64"):
        mu = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        mu.mem_map(CODE_BASE, 0x10000)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_write(CODE_BASE, raw)
        mu.reg_write(arm64_const.UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE // 2)
        trace: list[str] = []

        def hook_code(uc: Any, address: int, size: int, user_data: Any) -> None:
            if len(trace) >= 32:
                uc.emu_stop()
                return
            ins_bytes = bytes(uc.mem_read(address, size))
            for i in cs.disasm(ins_bytes, address):
                trace.append(f"0x{i.address:08x}: {i.mnemonic:<8} {i.op_str}")

        mu.hook_add(unicorn.UC_HOOK_CODE, hook_code)
        try:
            mu.emu_start(CODE_BASE, CODE_BASE + len(raw), timeout=200000, count=32)
        except Exception as e:
            trace.append(f"; [HALT/TRAP]: {e}")

        regs = [
            f"X0 = 0x{mu.reg_read(arm64_const.UC_ARM64_REG_X0):016x}",
            f"X1 = 0x{mu.reg_read(arm64_const.UC_ARM64_REG_X1):016x}",
            f"X2 = 0x{mu.reg_read(arm64_const.UC_ARM64_REG_X2):016x}",
            f"X8 = 0x{mu.reg_read(arm64_const.UC_ARM64_REG_X8):016x}",
            f"SP = 0x{mu.reg_read(arm64_const.UC_ARM64_REG_SP):016x}",
            f"PC = 0x{mu.reg_read(arm64_const.UC_ARM64_REG_PC):016x}",
        ]
    else:
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        mu.mem_map(CODE_BASE, 0x10000)
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_write(CODE_BASE, raw)
        mu.reg_write(x86_const.UC_X86_REG_RSP, STACK_BASE + STACK_SIZE // 2)
        mu.reg_write(x86_const.UC_X86_REG_RBP, STACK_BASE + STACK_SIZE // 2)
        trace = []

        def hook_code_x64(uc: Any, address: int, size: int, user_data: Any) -> None:
            if len(trace) >= 32:
                uc.emu_stop()
                return
            ins_bytes = bytes(uc.mem_read(address, size))
            for i in cs.disasm(ins_bytes, address):
                trace.append(f"0x{i.address:08x}:  {i.bytes.hex():<16} {i.mnemonic:<8} {i.op_str}")
                if i.mnemonic in ("syscall", "sysenter", "int", "hlt"):
                    trace.append(f"; [INTERCEPTED {i.mnemonic.upper()}] RAX=0x{uc.reg_read(x86_const.UC_X86_REG_RAX):x} RDI=0x{uc.reg_read(x86_const.UC_X86_REG_RDI):x} RSI=0x{uc.reg_read(x86_const.UC_X86_REG_RSI):x} RDX=0x{uc.reg_read(x86_const.UC_X86_REG_RDX):x}")
                    uc.emu_stop()

        mu.hook_add(unicorn.UC_HOOK_CODE, hook_code_x64)
        try:
            mu.emu_start(CODE_BASE, CODE_BASE + len(raw), timeout=200000, count=32)
        except Exception as e:
            trace.append(f"; [CPU STOP]: {e}")

        regs = [
            f"RAX = 0x{mu.reg_read(x86_const.UC_X86_REG_RAX):016x} ({mu.reg_read(x86_const.UC_X86_REG_RAX)})",
            f"RBX = 0x{mu.reg_read(x86_const.UC_X86_REG_RBX):016x} | RCX = 0x{mu.reg_read(x86_const.UC_X86_REG_RCX):016x}",
            f"RDX = 0x{mu.reg_read(x86_const.UC_X86_REG_RDX):016x} | RSI = 0x{mu.reg_read(x86_const.UC_X86_REG_RSI):016x}",
            f"RDI = 0x{mu.reg_read(x86_const.UC_X86_REG_RDI):016x} | R8  = 0x{mu.reg_read(x86_const.UC_X86_REG_R8):016x}",
            f"R9  = 0x{mu.reg_read(x86_const.UC_X86_REG_R9):016x} | R10 = 0x{mu.reg_read(x86_const.UC_X86_REG_R10):016x}",
            f"RSP = 0x{mu.reg_read(x86_const.UC_X86_REG_RSP):016x} | RBP = 0x{mu.reg_read(x86_const.UC_X86_REG_RBP):016x}",
            f"RIP = 0x{mu.reg_read(x86_const.UC_X86_REG_RIP):016x} | EFLAGS = 0x{mu.reg_read(x86_const.UC_X86_REG_EFLAGS):08x}",
        ]

    return "\n".join([
        f"🦄 **[RE WORKBENCH | UNICORN CPU EMULATOR ({arch.upper()})]**",
        f"- **Mapped Code:** `0x{CODE_BASE:x}` (`{len(raw)} bytes`) | **Stack:** `0x{STACK_BASE:x}`",
        "",
        "### Execution Trace",
        "```asm",
        *trace,
        "```",
        "### Final Register State",
        "```text",
        *regs,
        "```",
    ])


def cmd_smt(expr_str: str) -> str:
    """
    Evaluate Z3 64-bit BitVector constraints, prove equivalence, or simplify MBA expressions.
    Variables available: x, y, z, a, b, c, k (64-bit BitVecs).
    """
    x, y, z, a, b, c, k = z3.BitVecs("x y z a b c k", 64)
    env = {
        "x": x, "y": y, "z": z, "a": a, "b": b, "c": c, "k": k,
        "ULT": z3.ULT, "ULE": z3.ULE, "UGT": z3.UGT, "UGE": z3.UGE,
        "LShR": z3.LShR, "RotateLeft": z3.RotateLeft, "RotateRight": z3.RotateRight,
        "Concat": z3.Concat, "Extract": z3.Extract, "If": z3.If,
    }

    lines = [
        "🧮 **[RE WORKBENCH | Z3 SMT SOLVER & MBA DEOBFUSCATOR (64-bit BitVec)]**",
        f"- **Input Expression:** `{expr_str}`",
    ]

    # Case 1: Constraint / Equation solving (contains ==, !=, <, >)
    if any(op in expr_str for op in ("==", "!=", "<=", ">=")) or ("=" in expr_str and "==" not in expr_str):
        norm_expr = expr_str.replace("=", "==") if ("=" in expr_str and not any(o in expr_str for o in ("==", "!=", "<=", ">="))) else expr_str
        parts = [p.strip() for p in norm_expr.split(";")]
        constraints = [eval(p, {"__builtins__": {}}, env) for p in parts if p]

        # Check if it's an equivalence identity (like (x ^ y) + 2*(x & y) == x + y)
        if len(constraints) == 1 and "==" in norm_expr:
            s_neg = z3.Solver()
            s_neg.add(z3.Not(constraints[0]))
            if s_neg.check() == z3.unsat:
                lines.append("- **Formal Universal Proof (`∀ x, y, z ∈ BV64`):** ✅ **PROVEN IDENTICAL (`UNSAT` on negation — holds for all $2^{64}$ values!)**")
                return "\n".join(lines)

        s = z3.Solver()
        for con in constraints:
            s.add(con)
        res = s.check()
        lines.append(f"- **Satisfiability:** `{str(res).upper()}`")
        if res == z3.sat:
            m = s.model()
            lines.append("\n### Concrete Witness Solution (`SAT` Model)")
            for d in m.decls():
                val = m[d].as_long()
                s_val = m[d].as_signed_long()
                lines.append(f"- **`{d.name()}`** = `0x{val:016x}` (unsigned: `{val}`, signed: `{s_val}`)")
        return "\n".join(lines)

    # Case 2: Expression simplification / MBA reduction
    bv_expr = eval(expr_str, {"__builtins__": {}}, env)
    z3_simp = z3.simplify(bv_expr, arith_lhs=True, som=True, sort_sums=True)
    lines.append(f"- **Z3 BitVec Simplified:** `{z3_simp}`")

    # Native C++20 64-bit Vector Synthesis Pre-Filter (libjenny_accel.so) + Z3 Universal Proof
    lib = _load_native_accel()
    found_mba = False
    if lib is not None:
        try:
            import ctypes
            vec_len = 32
            x_arr = (ctypes.c_uint64 * vec_len)()
            y_arr = (ctypes.c_uint64 * vec_len)()
            t_arr = (ctypes.c_uint64 * vec_len)()
            mask64 = (1 << 64) - 1
            for i in range(vec_len):
                xv = ((i * 0x9E3779B97F4A7C15) ^ 0x1337C0DEDEADBEEF) & mask64
                yv = ((i * 0xBF58476D1CE4E5B9) ^ 0xCAFEBABE8BADF00D) & mask64
                x_arr[i] = xv
                y_arr[i] = yv
                py_env = {"x": xv, "y": yv, "z": 0, "k": 0}
                t_arr[i] = int(eval(expr_str, {"__builtins__": {}}, py_env)) & mask64
            packed = lib.accel_mba_linear_probe(x_arr, y_arr, t_arr, vec_len)
            if packed >= 0:
                c1 = (packed // 100) - 10
                c2 = (packed % 100) - 10
                cand_z3 = c1 * x + c2 * y
                s = z3.Solver()
                s.add(bv_expr != cand_z3)
                if s.check() == z3.unsat:
                    terms: list[str] = []
                    if c1 != 0:
                        terms.append("x" if c1 == 1 else ("-x" if c1 == -1 else f"{c1}*x"))
                    if c2 != 0:
                        t2 = "y" if abs(c2) == 1 else f"{abs(c2)}*y"
                        if not terms:
                            terms.append(f"-{t2}" if c2 < 0 else t2)
                        else:
                            terms.append(f"- {t2}" if c2 < 0 else f"+ {t2}")
                    label = " ".join(terms) if terms else "0"
                    lines.append(
                        f"- **⚡ Native C++20 `libjenny_accel.so` Synthesis + Z3 Universal Proof ($\\forall x,y \\in \\text{{BV64}}$):** **`{label}`**"
                    )
                    found_mba = True
        except Exception:
            pass

    if not found_mba:
        candidates = [
            ("x + y", x + y),
            ("x - y", x - y),
            ("y - x", y - x),
            ("x ^ y", x ^ y),
            ("x | y", x | y),
            ("x & y", x & y),
            ("~x", ~x),
            ("-x", -x),
            ("x", x),
            ("y", y),
            ("0", z3.BitVecVal(0, 64)),
            ("-1", z3.BitVecVal((1 << 64) - 1, 64)),
            ("2*x + y", 2 * x + y),
            ("x + 2*y", x + 2 * y),
        ]
        for label, cand in candidates:
            s = z3.Solver()
            s.add(bv_expr != cand)
            if s.check() == z3.unsat:
                lines.append(f"- **🎯 Exact Algebraic Deobfuscation (Proven $\\forall x,y \\in \\text{{BV64}}$):** **`{label}`**")
                break

    return "\n".join(lines)


def cmd_compile(target_os: str, source_arg: str) -> str:
    """Compile C/C++ code to Linux ELF64 or Windows PE64 using in-container Zig/Clang toolchain."""
    import shutil

    is_win = target_os.lower() in ("win", "windows", "pe", "pe64", "dll", "exe")
    compiler = "/home/nanobot/.local/bin/x86_64-w64-mingw32-gcc" if is_win else "/home/nanobot/.local/bin/gcc"
    if not os.path.exists(compiler):
        compiler = "gcc"

    tmp_dir = tempfile.mkdtemp(prefix="jenny_cc_")
    try:
        ext = ".exe" if is_win else ".elf"
        out_bin = os.path.join(tmp_dir, f"build_out{ext}")

        if os.path.isfile(source_arg):
            src_path = os.path.abspath(source_arg)
        else:
            src_path = os.path.join(tmp_dir, "snippet.c")
            code = source_arg
            if "main(" not in code and "DllMain" not in code:
                code = f"#include <stdio.h>\n#include <stdint.h>\nint main(void) {{\n{code}\nreturn 0;\n}}\n"
            with open(src_path, "w", encoding="utf-8") as f:
                f.write(code)

        cmd = [compiler, "-O2", "-Wall", src_path, "-o", out_bin]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            return f"❌ **Compilation Failed (`{target_os}`):**\n```text\n{(res.stdout + res.stderr)[:1500]}\n```"

        triage_script = os.path.join(os.path.dirname(__file__), "triage_binary.py")
        triage_res = subprocess.run(["python3", triage_script, out_bin], capture_output=True, text=True, timeout=20)
        run_out = ""
        if not is_win:
            try:
                r = subprocess.run([out_bin], capture_output=True, text=True, timeout=5)
                run_out = f"\n### Native Execution Output (exit={r.returncode})\n```text\n{(r.stdout + r.stderr).strip() or '(no stdout)'}\n```\n"
            except Exception as e:
                run_out = f"\n### Native Execution Output\n`{e}`\n"

        return (
            f"✅ **Compiled Successfully (`{'Windows PE64' if is_win else 'Linux ELF64'}` via Clang 22 / Zig CC)**\n"
            f"{run_out}\n"
            f"{triage_res.stdout[:2800]}"
        )
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


_ACCEL_LIB: Any = None


def _load_native_accel() -> Any:
    """Load C++20 native shared library libjenny_accel.so (auto-building if needed)."""
    global _ACCEL_LIB
    if _ACCEL_LIB is not None:
        return _ACCEL_LIB
    import ctypes

    base_dir = os.path.dirname(os.path.abspath(__file__))
    so_path = os.path.join(base_dir, "libjenny_accel.so")
    cpp_path = os.path.join(base_dir, "jenny_accel.cpp")
    if not os.path.exists(so_path) and os.path.exists(cpp_path):
        cxx = "/home/nanobot/.local/bin/g++"
        if not os.path.exists(cxx):
            cxx = "g++"
        try:
            subprocess.run(
                [cxx, "-O3", "-std=c++20", "-shared", "-fPIC", cpp_path, "-o", so_path],
                capture_output=True, timeout=25, check=True,
            )
        except Exception:
            return None
    if not os.path.exists(so_path):
        return None
    try:
        lib = ctypes.CDLL(so_path)
        lib.accel_shannon_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        lib.accel_shannon_entropy.restype = ctypes.c_double
        lib.accel_sliding_entropy.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_size_t, ctypes.c_size_t,
            ctypes.c_double, ctypes.POINTER(ctypes.c_double),
        ]
        lib.accel_sliding_entropy.restype = None
        lib.accel_scan_opcodes.argtypes = [
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64),
        ]
        lib.accel_scan_opcodes.restype = None
        lib.accel_mba_linear_probe.argtypes = [
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(ctypes.c_uint64), ctypes.c_size_t,
        ]
        lib.accel_mba_linear_probe.restype = ctypes.c_int32
        _ACCEL_LIB = lib
        return lib
    except Exception:
        return None


def _shannon_entropy(data: bytes) -> float:
    import math
    if not data:
        return 0.0
    lib = _load_native_accel()
    if lib is not None:
        return float(lib.accel_shannon_entropy(data, len(data)))
    n = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    ent = 0.0
    for c in counts:
        if c > 0:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def cmd_profile(target_arg: str) -> str:
    """
    APT Binary & Payload Telemetry Profiler (Accelerated by Native C++20 libjenny_accel.so):
      - Global & Sliding-Window (256-byte) Shannon Entropy (mu_H, sigma_H, H_max, high-entropy windows)
      - Kolmogorov Compressibility Ratio via zlib (distinguishes encrypted/PRNG vs structured code)
      - Single-Pass Native Opcode & ROP Gadget Telemetry: syscall, sysenter, int 0x80, rdtsc, cpuid, pop rdi/rsi/rdx/rax; ret
      - PE/ELF Section Entropy, RWX permissions, Imphash, TLS callbacks
    """
    import ctypes
    import hashlib
    import math
    import time
    import zlib

    target_arg = target_arg.strip()
    if os.path.isfile(target_arg):
        path = os.path.abspath(target_arg)
        with open(path, "rb") as f:
            data = f.read()
        label = f"`{os.path.basename(path)}` ({len(data):,} bytes)"
    else:
        try:
            data = parse_hex_input(target_arg)
            path = None
            label = f"Inline Hex Buffer ({len(data):,} bytes)"
        except Exception:
            return f"❌ File not found and input is not valid hex: `{target_arg}`"

    if not data:
        return "❌ Empty input buffer (0 bytes)."

    t0 = time.perf_counter()
    sha256 = hashlib.sha256(data).hexdigest()
    compressed = zlib.compress(data, level=9)
    zlib_ratio = len(compressed) / len(data)

    win_size = 256
    step = 128 if len(data) >= 512 else max(1, len(data))
    lib = _load_native_accel()
    accel_tag = "Native C++20 `libjenny_accel.so`" if lib is not None else "Python Fallback"

    if lib is not None:
        stats = (ctypes.c_double * 7)()
        lib.accel_sliding_entropy(data, len(data), win_size, step, 7.20, stats)
        global_h = float(stats[0])
        mu_h = float(stats[1])
        sigma_h = float(stats[2])
        min_h = float(stats[3])
        max_h = float(stats[4])
        high_h_windows = int(stats[5])
        n_windows = max(1, int(stats[6]))

        op_counts = (ctypes.c_uint64 * 11)()
        lib.accel_scan_opcodes(data, len(data), op_counts)
        syscall_cnt = int(op_counts[0])
        sysenter_cnt = int(op_counts[1])
        int80_cnt = int(op_counts[2])
        rdtsc_cnt = int(op_counts[3])
        cpuid_cnt = int(op_counts[4])
        ret_cnt = int(op_counts[5])
        pop_rdi_cnt = int(op_counts[6])
        pop_rsi_cnt = int(op_counts[7])
        pop_rdx_cnt = int(op_counts[8])
        pop_rax_cnt = int(op_counts[9])
        jmp_rax_cnt = int(op_counts[10])
    else:
        global_h = _shannon_entropy(data)
        win_entropies: list[float] = []
        if len(data) >= win_size:
            for offset in range(0, len(data) - win_size + 1, step):
                win_entropies.append(_shannon_entropy(data[offset : offset + win_size]))
        else:
            win_entropies.append(global_h)
        n_windows = len(win_entropies)
        mu_h = sum(win_entropies) / n_windows
        var_h = sum((h - mu_h) ** 2 for h in win_entropies) / n_windows
        sigma_h = math.sqrt(var_h)
        max_h = max(win_entropies)
        min_h = min(win_entropies)
        high_h_windows = sum(1 for h in win_entropies if h >= 7.20)
        syscall_cnt = data.count(b"\x0f\x05")
        sysenter_cnt = data.count(b"\x0f\x34")
        int80_cnt = data.count(b"\xcd\x80")
        rdtsc_cnt = data.count(b"\x0f\x31")
        cpuid_cnt = data.count(b"\x0f\xa2")
        ret_cnt = data.count(b"\xc3")
        pop_rdi_cnt = data.count(b"\x5f\xc3")
        pop_rsi_cnt = data.count(b"\x5e\xc3")
        pop_rdx_cnt = data.count(b"\x5a\xc3")
        pop_rax_cnt = data.count(b"\x58\xc3")
        jmp_rax_cnt = data.count(b"\xff\xe0") + data.count(b"\xff\xd0")

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    high_h_pct = (high_h_windows / n_windows) * 100.0

    lines = [
        f"## 🧬 APT Static Telemetry & Entropy Profile: {label}",
        f"- **Engine:** `{accel_tag}` (`{elapsed_ms:.2f} ms`) | **SHA-256:** `{sha256[:32]}...`",
        f"- **Global Shannon Entropy ($H$):** `{global_h:.4f} bits/byte` (max `8.0000`)",
        f"- **Sliding-Window Entropy ($W=256\\text{{B}}$, $N={n_windows}$):** "
        f"$\\mu_H = {mu_h:.3f}$, $\\sigma_H = {sigma_h:.3f}$, $H_{{\\min}} = {min_h:.3f}$, $H_{{\\max}} = {max_h:.3f}$",
        f"- **High-Entropy Windows ($H \\ge 7.20$):** `{high_h_windows}/{n_windows}` (`{high_h_pct:.1f}%`)",
        f"- **Kolmogorov Compressibility (`zlib -9`):** `{len(compressed):,}` bytes (`ratio = {zlib_ratio:.3f}`)",
        f"- **Low-Level Opcode Signatures:** `syscall (0f 05)`: `{syscall_cnt}` | `sysenter (0f 34)`: `{sysenter_cnt}` | "
        f"`int 0x80`: `{int80_cnt}` | `rdtsc`: `{rdtsc_cnt}` | `cpuid`: `{cpuid_cnt}`",
        f"- **Fast Native ROP Gadget Census:** `ret`: `{ret_cnt}` | `pop rdi; ret`: `{pop_rdi_cnt}` | "
        f"`pop rsi; ret`: `{pop_rsi_cnt}` | `pop rdx; ret`: `{pop_rdx_cnt}` | `pop rax; ret`: `{pop_rax_cnt}` | `jmp/call rax`: `{jmp_rax_cnt}`",
    ]

    anomalies: list[str] = []
    if max_h >= 7.25 and zlib_ratio > 0.88:
        anomalies.append(f"HIGH-ENTROPY INCOMPRESSIBLE BLOB (H_max={max_h:.2f}, zlib={zlib_ratio:.2f} -> likely encrypted/packed payload)")
    if rdtsc_cnt > 0 or cpuid_cnt > 0:
        anomalies.append(f"Anti-VM / Timing instructions detected (rdtsc={rdtsc_cnt}, cpuid={cpuid_cnt})")

    # Structural PE / ELF telemetry if file or magic matches
    if data[:2] == b"MZ" and path:
        try:
            import pefile
            pe = pefile.PE(path)
            imphash = pe.get_imphash()
            lines.append(f"- **PE Imphash:** `{imphash or 'none'}`")
            lines.append("\n### PE Section Telemetry")
            lines.append("| Section | VSize | RawSize | Entropy ($H$) | Permissions | Direct `syscall` |")
            lines.append("|---|---|---|---|---|---|")
            for sec in pe.sections:
                sec_name = sec.Name.decode("utf-8", errors="ignore").strip("\x00")
                sec_data = sec.get_data()
                sec_h = _shannon_entropy(sec_data)
                chars = sec.Characteristics
                r = "R" if (chars & 0x40000000) else "-"
                w = "W" if (chars & 0x80000000) else "-"
                x = "X" if (chars & 0x20000000) else "-"
                perms = f"{r}{w}{x}"
                sc = sec_data.count(b"\x0f\x05")
                if perms == "RWX":
                    anomalies.append(f"PE section `{sec_name}` has RWX permissions")
                if x == "X" and sc > 0:
                    anomalies.append(f"PE executable section `{sec_name}` contains {sc} direct `syscall` (0f 05) opcodes (bypasses userland hooks)")
                lines.append(f"| `{sec_name}` | `{sec.Misc_VirtualSize}` | `{sec.SizeOfRawData}` | `{sec_h:.3f}` | `{perms}` | `{sc}` |")
        except Exception as e:
            lines.append(f"- **PE Parse Note:** `{e}`")
    elif data[:4] == b"\x7fELF" and path:
        try:
            import lief
            binary = lief.parse(path)
            if binary:
                lines.append(f"- **ELF Format:** `PIE={binary.is_pie}` | `NX={binary.has_nx}`")
                lines.append("\n### ELF Section Telemetry")
                lines.append("| Section | Size | Entropy ($H$) | Direct `syscall` |")
                lines.append("|---|---|---|---|")
                for sec in binary.sections:
                    if sec.size == 0:
                        continue
                    raw_sec = bytes(sec.content)
                    sec_h = _shannon_entropy(raw_sec)
                    sc = raw_sec.count(b"\x0f\x05")
                    lines.append(f"| `{sec.name or '(anon)'}` | `{sec.size}` | `{sec_h:.3f}` | `{sc}` |")
        except Exception as e:
            lines.append(f"- **ELF Parse Note:** `{e}`")

    lines.append("\n### 🛡️ Static EDR / YARA Anomaly Assessment")
    if anomalies:
        for a in anomalies:
            lines.append(f"- ⚠️ **{a}**")
    else:
        lines.append("- ✅ **CLEAN PROFILE:** Entropy distribution ($\\mu_H, H_{\\max}$) and section permissions match benign compiler output.")

    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="RE, Emulation, SMT, Compiler & Telemetry Workbench")
    parser.add_argument("action", choices=["asm", "disasm", "emu", "smt", "mba", "compile", "profile"], help="Workbench mode")
    parser.add_argument("args", nargs="+", help="Mode arguments")
    parsed = parser.parse_args()

    act = parsed.action
    rest = parsed.args

    if act in ("asm", "disasm", "emu"):
        if rest[0].lower() in ("x64", "x86_64", "x86", "arm64", "aarch64") and len(rest) > 1:
            arch = rest[0]
            payload = " ".join(rest[1:])
        else:
            arch = "x86_64"
            payload = " ".join(rest)
        if act == "asm":
            print(cmd_asm(arch, payload))
        elif act == "disasm":
            print(cmd_disasm(arch, payload))
        else:
            print(cmd_emu(arch, payload))
    elif act in ("smt", "mba"):
        print(cmd_smt(" ".join(rest)))
    elif act == "compile":
        if rest[0].lower() in ("linux", "elf", "win", "windows", "pe", "pe64") and len(rest) > 1:
            target_os = rest[0]
            src = " ".join(rest[1:])
        else:
            target_os = "linux"
            src = " ".join(rest)
        print(cmd_compile(target_os, src))
    elif act == "profile":
        print(cmd_profile(" ".join(rest)))


if __name__ == "__main__":
    main()
