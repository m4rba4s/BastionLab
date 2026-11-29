#!/usr/bin/env bash
set -euo pipefail

mkdir -p /state/profiles /state/staged /state/shots /state/staging /tmp/.X11-unix 2>/dev/null || true
chmod 700 /state/profiles /state/staged /state/shots /state/staging 2>/dev/null || true

exec python3 /app/browserd.py
