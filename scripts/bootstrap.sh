#!/usr/bin/env bash
set -euo pipefail

# BastionLab Clean-Clone Bootstrapper
# Generates isolated 256-bit IPC secrets (0600), private state directories (0700),
# installs bundled skills into data/workspace/skills, and brings up all 4 containers.

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB_DIR"

if [ ! -f .env ]; then
    cp .env.example .env
    chmod 600 .env
    echo "[!] Created .env from .env.example — fill in GEMINI_API_KEY, TELEGRAM_BOT_TOKEN, TELEGRAM_USER_ID before running again."
    exit 1
fi

gen_secret() {
    python3 -c 'import secrets; print(secrets.token_hex(32))'
}

for KEY in AEGIS_BROWSER_TOKEN SYNAPSE_REDIS_PASS BOUNTY_WORKER_TOKEN; do
    if grep -qE "^${KEY}=(REPLACE_WITH_|$)" .env; then
        VAL="$(gen_secret)"
        sed -i "s|^${KEY}=.*|${KEY}=${VAL}|" .env
    fi
done
chmod 600 .env

mkdir -p -m 700 data/workspace/{skills,income,memory,research/legal_cache,legal_drafts} browser_state/{profiles,staged,shots,staging} synapse_state worker_state/{repos,cache,exchange,home}
[ -f data/config.json ] || cp config.example.json data/config.json
chmod 600 data/config.json

# Populate workspace skills from repo templates on clean clone (preserves existing user customizations via -n/-u)
cp -ru skills/* data/workspace/skills/ 2>/dev/null || cp -r skills/* data/workspace/skills/

# Sync sidecar IPC tokens into agent workspace (0600)
set -a && source .env && set +a
printf '%s\n' "$AEGIS_BROWSER_TOKEN" > data/workspace/.browser_token
printf '%s\n' "$SYNAPSE_REDIS_PASS" > data/workspace/.synapse_token
printf '%s\n' "$BOUNTY_WORKER_TOKEN" > data/workspace/.worker_token
chmod 600 data/workspace/.browser_token data/workspace/.synapse_token data/workspace/.worker_token

echo "[*] Starting isolated sidecars (Synapse-Redis, Aegis-Browser, Bounty-Builder-Sandbox)..."
docker compose -f docker-compose.synapse.yml up -d
docker compose -f docker-compose.browser.yml up -d --build
docker compose -f docker-compose.worker.yml up -d --build
docker compose -f docker-compose.yml up -d --build

echo "[*] Wiring isolated internal-only IPC bridges to nanobot..."
docker network connect botz-browser-ipc nanobot 2>/dev/null || true
docker network connect botz-synapse-ipc nanobot 2>/dev/null || true
docker network connect botz-worker-ipc nanobot 2>/dev/null || true

echo "[OK] BastionLab 4-container stack is ONLINE."
docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
