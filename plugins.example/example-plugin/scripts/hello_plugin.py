#!/usr/bin/env python3
"""Minimal neutral example plugin demonstrating the BastionLab plugin interface."""
from __future__ import annotations

import argparse
import json


def run_check() -> dict[str, object]:
    return {"plugin": "example-plugin", "status": "ok", "tokens_used": 0}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="BastionLab neutral example plugin")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        print(json.dumps(run_check()))
        return 0
    print("BastionLab example-plugin ready. Pass --check for JSON health status.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
