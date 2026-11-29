#!/usr/bin/env python3
"""
Fail-Closed Secret & Credential Release Gate for BastionLab.

Uses strictly generic credential/key signatures. Operators can optionally add
personal denylist regexes (one per line) in a local gitignored `.audit_private.txt`
file or via `--extra-patterns-file`.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_FILENAMES = {
    ".env",
    ".secrets.env",
    ".gemini_keys.json",
    ".browser_token",
    ".synapse_token",
    ".worker_token",
    "id_ed25519",
    "id_rsa",
    "candidate_profile.json",
    "sent_applications.json",
    "harvested_emails.json",
}

GENERIC_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Google/Gemini API Key", re.compile(r"AQ\.(?!MOCK_TEST_KEY)[A-Za-z0-9._-]{12,}")),
    ("Google AIza Key", re.compile(r"AIza[A-Za-z0-9._-]{20,}")),
    ("GitHub Token", re.compile(r"gh[pousr]_(?!MOCKTESTTOKEN)[A-Za-z0-9_]{16,}")),
    ("OpenAI/Anthropic Key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Telegram Bot Token", re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}\b")),
    ("Private Key Header", re.compile(r"BEGIN (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY")),
]


def load_extra_patterns(extra_path: Path) -> list[tuple[str, re.Pattern[str]]]:
    patterns: list[tuple[str, re.Pattern[str]]] = []
    if extra_path.is_file():
        for idx, line in enumerate(extra_path.read_text(encoding="utf-8").splitlines(), 1):
            raw = line.strip()
            if not raw or raw.startswith("#"):
                continue
            patterns.append((f"Private Rule #{idx}", re.compile(raw)))
    return patterns


def scan_repo(extra_patterns: list[tuple[str, re.Pattern[str]]]) -> list[str]:
    all_patterns = GENERIC_SECRET_PATTERNS + extra_patterns
    violations: list[str] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if ".git" in path.parts:
            continue
        if path.name in FORBIDDEN_FILENAMES or path.suffix in (".so", ".pyc", ".tar", ".gz"):
            violations.append(f"FORBIDDEN_FILE: {path.relative_to(REPO_ROOT)}")
            continue
        if not path.is_file():
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(REPO_ROOT)
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, rx in all_patterns:
                if rx.search(line):
                    violations.append(f"{rel}:{lineno} [{label}] -> {line.strip()[:100]}")
    return violations


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--extra-patterns-file",
        default=str(REPO_ROOT / ".audit_private.txt"),
        help="Optional gitignored file with operator-specific denylist regexes",
    )
    ns = ap.parse_args()
    extra = load_extra_patterns(Path(ns.extra_patterns_file))
    violations = scan_repo(extra)
    if violations:
        print(f"❌ RELEASE AUDIT FAILED ({len(violations)} violation(s) found):", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    file_count = sum(1 for p in REPO_ROOT.rglob("*") if p.is_file() and ".git" not in p.parts)
    print(f"✅ [BASTIONLAB AUDIT GATE] 0 leaked credentials or forbidden files across {file_count} audited files.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
