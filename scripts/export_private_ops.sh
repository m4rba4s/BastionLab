#!/usr/bin/env bash
# BastionLab Private Ops Plugin Migration Helper
# Usage:
#   ./scripts/export_private_ops.sh export <dest_dir>   # Export optional plugins to a private directory (chmod 0700)
#   ./scripts/export_private_ops.sh install <plugin> <workspace_skills_dir>
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGINS_DIR="${ROOT_DIR}/plugins.example"

cmd="${1:-help}"
case "$cmd" in
  export)
    dest="${2:?Usage: $0 export <private_dest_dir>}"
    mkdir -p "$dest"
    chmod 0700 "$dest"
    cp -a "${PLUGINS_DIR}/." "$dest/"
    echo "✅ Exported optional/private ops plugins to ${dest} (mode 0700)."
    ;;
  install)
    plugin="${2:?Usage: $0 install <plugin_name> <workspace_skills_dir>}"
    target="${3:?Usage: $0 install <plugin_name> <workspace_skills_dir>}"
    src="${PLUGINS_DIR}/${plugin}"
    if [[ ! -d "$src" ]]; then
      echo "❌ Unknown plugin '${plugin}'. Available: $(ls -1 "${PLUGINS_DIR}")" >&2
      exit 1
    fi
    mkdir -p "${target}/${plugin}"
    cp -a "${src}/." "${target}/${plugin}/"
    echo "✅ Installed optional plugin '${plugin}' into ${target}/${plugin}."
    ;;
  *)
    echo "Usage:"
    echo "  $0 export <private_dest_dir>"
    echo "  $0 install <plugin_name> <workspace_skills_dir>"
    ;;
esac
