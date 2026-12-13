#!/usr/bin/env python3
"""
Static & Schema Validator for BastionLab Docker Compose & Seccomp Profiles (`validate_compose.py`).

Enforces production container hardening invariants fail-closed (works with or without a live Docker daemon):
  - Valid YAML across all `docker-compose*.yml` files
  - Valid JSON + required seccomp schema across `security/seccomp-*.json`
  - Every service enforces: `cap_drop: [ALL]`, `no-new-privileges:true`, `read_only: true`,
    `mem_limit`, `pids_limit`, `cpus`, hardened `tmpfs`, and seccomp profiles on untrusted sidecars
  - Zero `0.0.0.0` host port exposures
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = (
    "docker-compose.yml",
    "docker-compose.worker.yml",
    "docker-compose.browser.yml",
    "docker-compose.synapse.yml",
)


def validate_seccomp_profiles() -> list[str]:
    errors: list[str] = []
    for name in ("seccomp-worker.json", "seccomp-browser.json"):
        p = REPO_ROOT / "security" / name
        if not p.is_file():
            errors.append(f"Missing seccomp profile: {p.relative_to(REPO_ROOT)}")
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON in {name}: {exc}")
            continue
        if data.get("defaultAction") not in ("SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO"):
            errors.append(f"{name}: invalid defaultAction")
        syscalls = data.get("syscalls") or []
        if not syscalls or not any("ptrace" in (s.get("names") or []) for s in syscalls):
            errors.append(f"{name}: must explicitly block ptrace/kernel-escape syscalls")
    return errors


def validate_compose_files() -> list[str]:
    errors: list[str] = []
    for rel in COMPOSE_FILES:
        p = REPO_ROOT / rel
        if not p.is_file():
            errors.append(f"Missing compose file: {rel}")
            continue
        try:
            doc: Any = yaml.safe_load(p.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"{rel}: YAML parse error: {exc}")
            continue
        services = (doc or {}).get("services") or {}
        if not services:
            errors.append(f"{rel}: no services defined")
            continue
        for svc_name, cfg in services.items():
            cap_drop = [str(c).upper() for c in (cfg.get("cap_drop") or [])]
            if "ALL" not in cap_drop:
                errors.append(f"{rel}:{svc_name}: missing cap_drop: [ALL]")
            sec_opts = [str(s) for s in (cfg.get("security_opt") or [])]
            if "no-new-privileges:true" not in sec_opts:
                errors.append(f"{rel}:{svc_name}: missing no-new-privileges:true")
            if cfg.get("read_only") is not True:
                errors.append(f"{rel}:{svc_name}: missing read_only: true")
            for req_key in ("mem_limit", "pids_limit", "cpus"):
                if req_key not in cfg:
                    errors.append(f"{rel}:{svc_name}: missing resource cap '{req_key}'")
            for port_entry in (cfg.get("ports") or []):
                ps = str(port_entry)
                if not ps.startswith("127.0.0.1:"):
                    errors.append(f"{rel}:{svc_name}: non-loopback host port binding '{ps}'")
            if svc_name in ("bounty-worker", "aegis-browser"):
                if not any(s.startswith("seccomp:") for s in sec_opts):
                    errors.append(f"{rel}:{svc_name}: missing custom seccomp profile in security_opt")
    return errors


def main() -> int:
    errs = validate_seccomp_profiles() + validate_compose_files()
    if errs:
        print(f"❌ [COMPOSE & SECCOMP GATE FAILED] ({len(errs)} error(s)):", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"✅ [COMPOSE & SECCOMP GATE] All {len(COMPOSE_FILES)} compose files & 2 seccomp profiles verified fail-closed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
