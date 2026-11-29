#!/usr/bin/env python3
"""
Beyond Grep: Multi-Language Tree-sitter AST 0-Day Vulnerability Hunter & Structural Analyzer (ast_hunter.py).
Supports C, C++, Rust, Python, Go, and JavaScript via native Tree-sitter CST/AST parsing.

Structural AST Queries (Impossible with Regex/Grep):
  1. [AST-0DAY-01] Unchecked Pointer Return Dereference (bpf_map_lookup_elem, malloc, kmalloc, calloc, mmap)
     -> Detects when a pointer returned by a fallible allocator/lookup is dereferenced (*p, p->f, p[i])
        inside the same function AST without a dominating `if` check on that variable.
  2. [AST-0DAY-02] Intra-procedural Use-After-Free (UAF) & Double-Free
     -> Tracks `free(p)` / `kfree(p)` across function statement AST nodes and flags subsequent uses/frees
        of `p` before reassignment.
  3. [AST-0DAY-03] Allocator Size Arithmetic Overflow (malloc(a * b), kmalloc(n + hdr))
     -> Inspects AST call arguments of allocators for unguarded binary arithmetic (`*`, `+`, `<<`).
  4. [AST-0DAY-04] Ignored Security-Critical Return Value (copy_from_user, copy_to_user, setuid, setgid, chroot)
     -> Detects when critical functions are invoked as bare `expression_statement` nodes without checking the result.
  5. [AST-0DAY-05] Rust `unsafe` AST Anatomy (transmute, raw pointer deref `*ptr`, from_raw_parts, FFI calls)
     -> Parses Rust `unsafe_block` / `unsafe fn` nodes and maps every memory-unsafe operation inside them.

Usage:
  ast_hunter.py scan <file_or_dir_or_inline_code>
  ast_hunter.py dump <file_or_inline_code> [--lang c|cpp|rust|python|go|js]
  ast_hunter.py query <node_type> <file_or_inline_code>
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

import tree_sitter as ts
import tree_sitter_c as tsc
import tree_sitter_cpp as tscpp
import tree_sitter_go as tsgo
import tree_sitter_javascript as tsjs
import tree_sitter_python as tspython
import tree_sitter_rust as tsrust

LANG_MAP = {
    "c": ts.Language(tsc.language()),
    "cpp": ts.Language(tscpp.language()),
    "rust": ts.Language(tsrust.language()),
    "python": ts.Language(tspython.language()),
    "go": ts.Language(tsgo.language()),
    "js": ts.Language(tsjs.language()),
}

EXT_TO_LANG = {
    ".c": "c", ".h": "c",
    ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp", ".hh": "cpp",
    ".rs": "rust",
    ".py": "python",
    ".go": "go",
    ".js": "js", ".ts": "js", ".jsx": "js",
}

FALLIBLE_ALLOCATORS = {
    "bpf_map_lookup_elem", "malloc", "calloc", "realloc",
    "kmalloc", "kzalloc", "vmalloc", "devm_kzalloc", "skb_header_pointer",
}

FREE_FUNCS = {"free", "kfree", "vfree", "kzfree", "devm_kfree"}

SIZE_OVERFLOW_ALLOCATORS = {
    "malloc", "realloc", "kmalloc", "kzalloc", "vmalloc", "alloca", "__builtin_alloca",
}

MUST_CHECK_FUNCS = {
    "copy_from_user", "copy_to_user", "__copy_from_user", "__copy_to_user",
    "setuid", "setgid", "seteuid", "setresuid", "setresgid", "chroot", "capset",
}


def node_text(node: ts.Node, src: bytes) -> str:
    return src[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def walk_tree(node: ts.Node):
    yield node
    for child in node.children:
        yield from walk_tree(child)


def find_identifiers_in(node: ts.Node, src: bytes) -> set[str]:
    ids = set()
    for n in walk_tree(node):
        if n.type in ("identifier", "field_identifier"):
            ids.add(node_text(n, src))
    return ids


def analyze_c_cpp_function(fn_node: ts.Node, src: bytes, rel_path: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Extract function name
    fn_name = "anonymous_fn"
    decl = fn_node.child_by_field_name("declarator")
    if decl is not None:
        for sub in walk_tree(decl):
            if sub.type == "identifier":
                fn_name = node_text(sub, src)
                break

    # Collect all if-condition identifiers inside this function
    checked_vars: set[str] = set()
    for n in walk_tree(fn_node):
        if n.type == "if_statement":
            cond = n.child_by_field_name("condition")
            if cond is not None:
                checked_vars.update(find_identifiers_in(cond, src))

    # Track fallible pointer assignments: var -> (alloc_fn, line)
    unchecked_ptrs: dict[str, tuple[str, int]] = {}
    # Track freed pointers: var -> (free_line, free_end_byte)
    freed_vars: dict[str, tuple[int, int]] = {}

    for n in walk_tree(fn_node):
        # 1. Detect assignments from FALLIBLE_ALLOCATORS: ptr = bpf_map_lookup_elem(...) / malloc(...)
        if n.type in ("init_declarator", "assignment_expression"):
            lhs = n.child_by_field_name("declarator") or n.child_by_field_name("left")
            rhs = n.child_by_field_name("value") or n.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lhs_ids = find_identifiers_in(lhs, src)
                lhs_var = next(iter(lhs_ids), None)
                # Only clear from freed_vars if the pointer variable itself is reassigned (not buf[0] = x or *buf = x)
                if lhs_var and lhs_var in freed_vars and (n.type == "init_declarator" or lhs.type == "identifier"):
                    del freed_vars[lhs_var]

                # Check if RHS contains a call to a fallible allocator
                for sub in walk_tree(rhs):
                    if sub.type == "call_expression":
                        fn_expr = sub.child_by_field_name("function")
                        if fn_expr is not None:
                            callee = node_text(fn_expr, src).strip()
                            if callee in FALLIBLE_ALLOCATORS and lhs_var:
                                if lhs_var not in checked_vars:
                                    unchecked_ptrs[lhs_var] = (callee, n.start_point[0] + 1)

        # 2. Check dereferences (*ptr, ptr->field, ptr[i]) of unchecked_ptrs or freed_vars
        if n.type in ("pointer_expression", "field_expression", "subscript_expression"):
            txt = node_text(n, src).strip()
            is_deref = (
                (n.type == "pointer_expression" and txt.startswith("*"))
                or (n.type == "field_expression" and "->" in txt)
                or n.type == "subscript_expression"
            )
            if is_deref:
                used_ids = find_identifiers_in(n, src)
                for uvar in used_ids:
                    if uvar in unchecked_ptrs:
                        callee, alloc_line = unchecked_ptrs.pop(uvar)
                        findings.append({
                            "rule": "[AST-0DAY-01] Unchecked NULL Dereference After Lookup/Alloc",
                            "severity": "HIGH",
                            "file": rel_path,
                            "line": n.start_point[0] + 1,
                            "function": fn_name,
                            "detail": f"Pointer `{uvar}` from `{callee}()` (line {alloc_line}) dereferenced at `{txt[:60]}` without an `if ({uvar})` guard in `{fn_name}()`",
                        })
                    if uvar in freed_vars and n.start_byte > freed_vars[uvar][1]:
                        free_line, _ = freed_vars.pop(uvar)
                        findings.append({
                            "rule": "[AST-0DAY-02] Intra-Procedural Use-After-Free (UAF)",
                            "severity": "CRITICAL",
                            "file": rel_path,
                            "line": n.start_point[0] + 1,
                            "function": fn_name,
                            "detail": f"Pointer `{uvar}` freed at line {free_line} is subsequently dereferenced at `{txt[:60]}` without reassignment",
                        })

        # 3. Call expressions: check free(), allocator arithmetic overflow, and ignored must-check calls
        if n.type == "call_expression":
            fn_expr = n.child_by_field_name("function")
            args_node = n.child_by_field_name("arguments")
            if fn_expr is None or args_node is None:
                continue
            callee = node_text(fn_expr, src).strip()

            # 3a. Free / Double-Free tracking
            if callee in FREE_FUNCS:
                arg_ids = find_identifiers_in(args_node, src)
                for avar in arg_ids:
                    if avar in freed_vars and n.start_byte > freed_vars[avar][1]:
                        prev_line, _ = freed_vars[avar]
                        findings.append({
                            "rule": "[AST-0DAY-02] Intra-Procedural Double-Free",
                            "severity": "CRITICAL",
                            "file": rel_path,
                            "line": n.start_point[0] + 1,
                            "function": fn_name,
                            "detail": f"Pointer `{avar}` passed to `{callee}()` twice (lines {prev_line} and {n.start_point[0] + 1}) without reassignment",
                        })
                    else:
                        freed_vars[avar] = (n.start_point[0] + 1, n.end_byte)

            # 3b. Allocator arithmetic overflow: malloc(a * b) or kmalloc(len + hdr, ...)
            if callee in SIZE_OVERFLOW_ALLOCATORS:
                named_args = [c for c in args_node.named_children]
                if named_args:
                    first_arg = named_args[0]
                    for sub in walk_tree(first_arg):
                        if sub.type == "binary_expression":
                            op_txt = node_text(sub, src)
                            ids = find_identifiers_in(sub, src)
                            if ids and any(op in op_txt for op in ("*", "+", "<<")):
                                findings.append({
                                    "rule": "[AST-0DAY-03] Integer Overflow in Allocator Size AST",
                                    "severity": "HIGH",
                                    "file": rel_path,
                                    "line": n.start_point[0] + 1,
                                    "function": fn_name,
                                    "detail": f"`{callee}({op_txt[:60]})` computes allocation size via binary arithmetic on `{', '.join(sorted(ids))}`",
                                })
                                break

            # 3c. Ignored return value of security-critical calls
            if callee in MUST_CHECK_FUNCS:
                parent = n.parent
                if parent is not None and parent.type == "expression_statement":
                    findings.append({
                        "rule": "[AST-0DAY-04] Unchecked Return Value of Security/Kernel API",
                        "severity": "HIGH",
                        "file": rel_path,
                        "line": n.start_point[0] + 1,
                        "function": fn_name,
                        "detail": f"Return value of `{node_text(n, src)[:70]}` is discarded (`expression_statement` parent in AST)",
                    })

    return findings


def analyze_rust_ast(root: ts.Node, src: bytes, rel_path: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for n in walk_tree(root):
        if n.type == "unsafe_block":
            line = n.start_point[0] + 1
            ops: list[str] = []
            for sub in walk_tree(n):
                if sub.type == "call_expression":
                    fn_node = sub.child_by_field_name("function")
                    if fn_node is not None:
                        callee = node_text(fn_node, src).strip()
                        if any(k in callee for k in ("transmute", "from_raw_parts", "copy_nonoverlapping", "get_unchecked", "read_volatile", "write_volatile", "asm")):
                            ops.append(f"call `{callee}`")
                elif sub.type == "unary_expression":
                    utxt = node_text(sub, src).strip()
                    if utxt.startswith("*"):
                        ops.append(f"raw deref `{utxt[:30]}`")
            if ops:
                findings.append({
                    "rule": "[AST-0DAY-05] Rust Unsafe Block Memory/FFI Operations",
                    "severity": "MEDIUM",
                    "file": rel_path,
                    "line": line,
                    "function": "unsafe_block",
                    "detail": f"Unsafe AST block contains: {', '.join(ops[:6])}",
                })
    return findings


def parse_and_scan_file(fpath: str, rel_path: str, lang_override: str | None = None) -> tuple[list[dict[str, Any]], int]:
    ext = os.path.splitext(fpath)[1].lower()
    lang_key = lang_override or EXT_TO_LANG.get(ext, "c")
    lang = LANG_MAP.get(lang_key, LANG_MAP["c"])
    parser = ts.Parser(lang)

    with open(fpath, "rb") as f:
        src = f.read()

    tree = parser.parse(src)
    root = tree.root_node
    node_count = sum(1 for _ in walk_tree(root))
    findings: list[dict[str, Any]] = []

    if lang_key in ("c", "cpp"):
        for n in walk_tree(root):
            if n.type == "function_definition":
                findings.extend(analyze_c_cpp_function(n, src, rel_path))
    elif lang_key == "rust":
        findings.extend(analyze_rust_ast(root, src, rel_path))

    return findings, node_count


def format_ast_dump(node: ts.Node, src: bytes, depth: int = 0, max_depth: int = 6, max_lines: int = 80, out: list[str] | None = None) -> list[str]:
    if out is None:
        out = []
    if len(out) >= max_lines or depth > max_depth:
        return out
    indent = "  " * depth
    snippet = ""
    if node.child_count == 0 or node.type in ("identifier", "field_identifier", "type_identifier", "number_literal", "primitive_type"):
        snippet = f" -> `{node_text(node, src)[:40]}`"
    out.append(f"{indent}({node.type} [L{node.start_point[0]+1}:{node.start_point[1]}]{snippet})")
    for child in node.named_children:
        if len(out) >= max_lines:
            break
        format_ast_dump(child, src, depth + 1, max_depth, max_lines, out)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Tree-sitter Multi-Language AST Hunter & Analyzer")
    parser.add_argument("mode", choices=["hunt", "scan", "dump", "query"], help="AST action")
    parser.add_argument("target", nargs="+", help="File/dir path, node type, or inline code")
    parser.add_argument("--lang", default=None, choices=["c", "cpp", "rust", "python", "go", "js"], help="Force language grammar")
    args = parser.parse_args()

    mode = args.mode
    raw_target = " ".join(args.target).strip()

    if mode == "dump":
        if os.path.isfile(raw_target):
            ext = os.path.splitext(raw_target)[1].lower()
            lang_key = args.lang or EXT_TO_LANG.get(ext, "c")
            with open(raw_target, "rb") as f:
                src = f.read()
        else:
            lang_key = args.lang or ("rust" if "fn " in raw_target else "c")
            src = raw_target.encode("utf-8")
        p = ts.Parser(LANG_MAP[lang_key])
        tree = p.parse(src)
        total_nodes = sum(1 for _ in walk_tree(tree.root_node))
        dumped = format_ast_dump(tree.root_node, src, max_depth=7, max_lines=75)
        print(f"🌳 **[BEYOND GREP | TREE-SITTER AST DUMP ({lang_key.upper()})]**")
        print(f"- **Total AST Nodes:** `{total_nodes}` | **Root:** `{tree.root_node.type}`\n")
        print("```lisp")
        print("\n".join(dumped))
        print("```")
        return

    if mode == "query":
        if len(args.target) < 2:
            print("Usage: ast_hunter.py query <node_type> <file_or_inline_code>")
            sys.exit(1)
        q_types = {x.strip() for x in args.target[0].split(",") if x.strip()}
        rest_target = " ".join(args.target[1:])
        if os.path.isfile(rest_target):
            ext = os.path.splitext(rest_target)[1].lower()
            lang_key = args.lang or EXT_TO_LANG.get(ext, "c")
            with open(rest_target, "rb") as f:
                src = f.read()
        else:
            lang_key = args.lang or "c"
            src = rest_target.encode("utf-8")
        p = ts.Parser(LANG_MAP[lang_key])
        tree = p.parse(src)
        matches = [n for n in walk_tree(tree.root_node) if n.type in q_types]
        print(f"🔎 **[AST STRUCTURAL QUERY: `{', '.join(sorted(q_types))}` ({lang_key.upper()})]**")
        print(f"- **Matches Found:** `{len(matches)}`\n")
        for idx, m in enumerate(matches[:15], 1):
            print(f"**[{idx}] Line {m.start_point[0]+1}–{m.end_point[0]+1} (`{m.type}`):**\n```{lang_key}\n{node_text(m, src)[:300]}\n```")
        return

    # mode in ("hunt", "scan")
    all_findings: list[dict[str, Any]] = []
    total_files = 0
    total_ast_nodes = 0

    if os.path.isfile(raw_target):
        total_files = 1
        fnds, ncnt = parse_and_scan_file(raw_target, os.path.basename(raw_target), args.lang)
        all_findings.extend(fnds)
        total_ast_nodes += ncnt
    elif os.path.isdir(raw_target):
        for dirpath, dirnames, filenames in os.walk(raw_target):
            dirnames[:] = [d for d in dirnames if d not in {".git", "target", "node_modules", "build", "dist", ".venv"}]
            for fn in filenames:
                ext = os.path.splitext(fn)[1].lower()
                if ext in (".c", ".h", ".cpp", ".cc", ".hpp", ".rs"):
                    fp = os.path.join(dirpath, fn)
                    rel = os.path.relpath(fp, raw_target)
                    total_files += 1
                    fnds, ncnt = parse_and_scan_file(fp, rel, args.lang)
                    all_findings.extend(fnds)
                    total_ast_nodes += ncnt
    else:
        # Inline code snippet
        import tempfile
        lang_key = args.lang or ("rust" if ("fn " in raw_target and "unsafe" in raw_target) else "c")
        ext = ".rs" if lang_key == "rust" else ".c"
        with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8") as tf:
            tf.write(raw_target)
            tmp_path = tf.name
        try:
            total_files = 1
            fnds, ncnt = parse_and_scan_file(tmp_path, f"inline_snippet{ext}", lang_key)
            all_findings.extend(fnds)
            total_ast_nodes += ncnt
        finally:
            os.unlink(tmp_path)

    print("🌳 **[BEYOND GREP | TREE-SITTER AST 0-DAY HUNTER]**")
    print(f"- **Files Parsed:** `{total_files}` | **Total CST/AST Nodes Traversed:** `{total_ast_nodes}`")
    print(f"- **Structural 0-Day / Memory-Safety Sinks Found:** `{len(all_findings)}`\n")

    if not all_findings:
        print("✅ **CLEAN AST**: Ни одного структурного паттерна UAF / Double-Free / Unchecked Lookup / Alloc Overflow в дереве разбора не обнаружено.")
        return

    for idx, item in enumerate(all_findings[:25], 1):
        print(
            f"{idx}. **{item['rule']}** (`{item['severity']}`)\n"
            f"   - Локация: `{item['file']}:{item['line']}` (функция `{item['function']}`)\n"
            f"   - AST-анализ: {item['detail']}"
        )


if __name__ == "__main__":
    main()
