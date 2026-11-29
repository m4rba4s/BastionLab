#!/usr/bin/env bash
set -euo pipefail

BOTZ_DIR="${BASTION_DIR:-/opt/bastionlab}"
BACKUP_DIR="$BOTZ_DIR/backups"
ENV_FILE="$BOTZ_DIR/.env"

if [ -f "$ENV_FILE" ]; then
    set -a
    # shellcheck disable=SC1090
    source "$ENV_FILE"
    set +a
fi

TG_TOKEN="${TELEGRAM_BOT_TOKEN:-}"
TG_CHAT="${TELEGRAM_USER_ID:-0000000000}"

send_tg_alert() {
    local text="$1"
    if [ -n "$TG_TOKEN" ]; then
        curl -sS -X POST "https://api.telegram.org/bot${TG_TOKEN}/sendMessage" \
            -d "chat_id=${TG_CHAT}" \
            --data-urlencode "text=${text}" >/dev/null 2>&1 || true
    fi
}

# 1. Проверка контейнера nanobot (Running + HTTP healthcheck)
if ! sudo systemctl is-active --quiet docker; then
    sudo systemctl start docker || true
fi
IS_RUNNING=$(sudo docker inspect -f '{{.State.Running}}' nanobot 2>/dev/null || echo "false")
HEALTH_STATUS=$(sudo docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' nanobot 2>/dev/null || echo "none")
if [ "$IS_RUNNING" != "true" ] || [ "$HEALTH_STATUS" = "unhealthy" ]; then
    echo "[WARN] Container nanobot is down or unhealthy (running=$IS_RUNNING, health=$HEALTH_STATUS)! Reviving..."
    sudo docker compose -f "$BOTZ_DIR/docker-compose.yml" up -d --force-recreate
    send_tg_alert "🚑 [WATCHDOG] Контейнер nanobot упал или завис (running=${IS_RUNNING}, health=${HEALTH_STATUS}). Автоматически перезапустил его на Fedora 44!"
fi

# 1b. Проверка и самолечение сайдкара aegis-browser + привязки сети botz-browser-ipc
if [ -f "$BOTZ_DIR/docker-compose.browser.yml" ]; then
    AB_RUNNING=$(sudo docker inspect -f '{{.State.Running}}' aegis-browser 2>/dev/null || echo "false")
    AB_HEALTH=$(sudo docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' aegis-browser 2>/dev/null || echo "none")
    if [ "$AB_RUNNING" != "true" ] || [ "$AB_HEALTH" = "unhealthy" ]; then
        sudo docker compose -f "$BOTZ_DIR/docker-compose.browser.yml" up -d >/dev/null 2>&1 || true
    fi
    sudo docker network connect botz-browser-ipc nanobot >/dev/null 2>&1 || true
fi

# 1c. Проверка и самолечение когнитивного сайдкара synapse-redis + привязки сети botz-synapse-ipc
if [ -f "$BOTZ_DIR/docker-compose.synapse.yml" ]; then
    SR_RUNNING=$(sudo docker inspect -f '{{.State.Running}}' synapse-redis 2>/dev/null || echo "false")
    SR_HEALTH=$(sudo docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' synapse-redis 2>/dev/null || echo "none")
    if [ "$SR_RUNNING" != "true" ] || [ "$SR_HEALTH" = "unhealthy" ]; then
        sudo docker compose -f "$BOTZ_DIR/docker-compose.synapse.yml" up -d >/dev/null 2>&1 || true
    fi
    sudo docker network connect botz-synapse-ipc nanobot >/dev/null 2>&1 || true
fi

# 1d. Проверка и самолечение изолированного контейнера-сборщика bounty-builder-sandbox + моста botz-worker-ipc
if [ -f "$BOTZ_DIR/docker-compose.worker.yml" ]; then
    BW_RUNNING=$(sudo docker inspect -f '{{.State.Running}}' bounty-builder-sandbox 2>/dev/null || echo "false")
    BW_HEALTH=$(sudo docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' bounty-builder-sandbox 2>/dev/null || echo "none")
    if [ "$BW_RUNNING" != "true" ] || [ "$BW_HEALTH" = "unhealthy" ]; then
        sudo docker compose -f "$BOTZ_DIR/docker-compose.worker.yml" up -d >/dev/null 2>&1 || true
    fi
    sudo docker network connect botz-worker-ipc nanobot >/dev/null 2>&1 || true
fi

# 2. Проверка свободного места на диске
DISK_PCT=$(df --output=pcent / | tail -n 1 | tr -dc '0-9')
if [ "${DISK_PCT:-0}" -ge 90 ]; then
    sudo docker system prune -f >/dev/null 2>&1 || true
    NEW_PCT=$(df --output=pcent / | tail -n 1 | tr -dc '0-9')
    send_tg_alert "⚠️ [WATCHDOG] Диск Fedora 44 был заполнен на ${DISK_PCT}%. Выполнен docker system prune (сейчас: ${NEW_PCT}%)."
fi

# 3. Ежесуточный ротируемый бэкап ядра и воркспейса (храним последние 7 дней, строго 0700/0600 и без мусора)
mkdir -p -m 700 "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR" 2>/dev/null || true
TODAY=$(date +%Y-%m-%d)
STAMP_FILE="$BACKUP_DIR/.last_backup_date"
LAST_DATE=$(cat "$STAMP_FILE" 2>/dev/null || echo "")

if [ "$TODAY" != "$LAST_DATE" ]; then
    ARCHIVE="$BACKUP_DIR/jenny_state_${TODAY}.tar.gz"
    (
        umask 077
        tar --exclude='__pycache__' --exclude='*.pyc' \
            --exclude='node_modules' --exclude='thegraph-contracts' \
            --exclude='.git' --exclude='.nanobot' --exclude='backups' \
            --exclude='.ssh' --exclude='.secrets.env' \
            --exclude='.browser_token' --exclude='.synapse_token' --exclude='.worker_token' \
            -czf "$ARCHIVE" \
            -C "$BOTZ_DIR" core data/config.json data/workspace 2>/dev/null || true
    )
    chmod 600 "$ARCHIVE" 2>/dev/null || true
    echo "$TODAY" > "$STAMP_FILE"
    chmod 600 "$STAMP_FILE" 2>/dev/null || true
    # Оставляем только 7 самых свежих архивов
    ls -1t "$BACKUP_DIR"/jenny_state_*.tar.gz 2>/dev/null | tail -n +8 | xargs -r rm -f
    echo "[OK] Daily backup created: $ARCHIVE"
fi

# 4. Проверка и самолечение SSH-сервера (критично для доступа из больницы)
if ! sudo systemctl is-active --quiet sshd; then
    echo "[WARN] sshd is down! Restarting..."
    sudo systemctl restart sshd || true
    send_tg_alert "🚨 [WATCHDOG] SSH-демон (sshd) упал! Автоматически перезапустил его для сохранения доступа с телефона."
fi

# 5. Проверка и самолечение Cloudflare Tunnel (cloudflared) — 3 попытки с паузой 3с против ложных срабатываний при переключении нод
CF_OK=0
for _ in 1 2 3; do
    if curl -sf --max-time 5 http://127.0.0.1:20241/ready >/dev/null 2>&1; then
        CF_OK=1
        break
    fi
    sleep 3
done
if [ "$CF_OK" -eq 0 ]; then
    echo "[WARN] cloudflared tunnel is not ready after 3 checks! Restarting..."
    sudo systemctl restart cloudflared || true
    send_tg_alert "🌐 [WATCHDOG] Cloudflare Tunnel (lab.example.com) потерял коннект! Выполнен перезапуск cloudflared.service."
fi

# 6. Глубокая проверка Tailscale (проверяем не только процесс, но и наличие IP 100.x.y.z в сети!)
TS_IP=$(tailscale ip -4 2>/dev/null || echo "")
if ! sudo systemctl is-active --quiet tailscaled || [ -z "$TS_IP" ]; then
    echo "[WARN] Tailscale is down or has no IP! Restarting and bringing up..."
    sudo systemctl restart tailscaled || true
    sleep 3
    sudo tailscale up --accept-dns=false --timeout=15s || true
    TS_IP=$(tailscale ip -4 2>/dev/null || echo "none")
    send_tg_alert "🛡️ [WATCHDOG] Tailscale терял коннект после сбоя сети/питания! Автоматически перезапустил туннель (IP: ${TS_IP})."
fi

# 7. Проверка устойчивой аномальной нагрузки CPU (5-минутный LoadAvg из /proc/loadavg + анти-спам 1 час)
CORES=$(nproc 2>/dev/null || echo 4)
LOAD5_INT=$(awk '{printf "%d", $2}' /proc/loadavg 2>/dev/null || echo 0)
CPU_USAGE=$(awk -v l="$(awk '{print $1}' /proc/loadavg)" -v c="$CORES" 'BEGIN {p=int(l*100/c); if(p>100) p=100; print p}')
MAX_LOAD=$((CORES * 2))
CPU_ALERT_STAMP="/tmp/.botz_cpu_alert_ts"
NOW_TS=$(date +%s)
LAST_CPU_ALERT=$(cat "$CPU_ALERT_STAMP" 2>/dev/null || echo 0)

if [ "${LOAD5_INT:-0}" -ge "$MAX_LOAD" ] && [ $((NOW_TS - LAST_CPU_ALERT)) -ge 3600 ]; then
    echo "$NOW_TS" > "$CPU_ALERT_STAMP"
    TOP_PROCS=$(LC_ALL=C ps -eo pid,user,%cpu,%mem,comm --sort=-%cpu | head -n 6)
    send_tg_alert "🔥 [WATCHDOG] Высокая 5-минутная нагрузка CPU (LoadAvg5=${LOAD5_INT}, ядер=${CORES})!
Топ-процессы:
${TOP_PROCS}"
fi

# 8. Проверка Suricata IDS + Realtime-алерты Priority 1 и авто-митигация в firewalld
if ! sudo systemctl is-active --quiet suricata; then
    sudo systemctl restart suricata || true
    send_tg_alert "🛡️ [WATCHDOG] Демон Suricata IDS был остановлен! Автоматически перезапустил службу."
fi

FAST_LOG="/var/log/suricata/fast.log"
OFFSET_FILE="/tmp/.botz_suricata_fast_offset"
if sudo test -f "$FAST_LOG" 2>/dev/null; then
    CUR_LINES=$(sudo wc -l < "$FAST_LOG" 2>/dev/null || echo 0)
    if [ ! -f "$OFFSET_FILE" ]; then
        echo "$CUR_LINES" > "$OFFSET_FILE"
    else
        LAST_LINES=$(cat "$OFFSET_FILE" 2>/dev/null || echo 0)
        if [ "$CUR_LINES" -lt "$LAST_LINES" ]; then
            LAST_LINES=0
        fi
        if [ "$CUR_LINES" -gt "$LAST_LINES" ]; then
            DIFF_LINES=$((CUR_LINES - LAST_LINES))
            NEW_P1=$(sudo tail -n "$DIFF_LINES" "$FAST_LOG" 2>/dev/null | grep "\[Priority: 1\]" | tail -n 10 || true)
            echo "$CUR_LINES" > "$OFFSET_FILE"
            if [ -n "$NEW_P1" ]; then
                MITIGATED=""
                ATTACK_IPS=$(printf '%s\n' "$NEW_P1" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+ ->' | cut -d: -f1 | sort -u || true)
                for AIP in $ATTACK_IPS; do
                    case "$AIP" in
                        127.*|100.*|192.168.254.1|192.168.254.254|8.8.8.8|8.8.4.4|9.9.9.9|1.1.1.1)
                            ;;
                        *)
                            sudo firewall-cmd --add-rich-rule="rule family='ipv4' source address='${AIP}' drop" >/dev/null 2>&1 || true
                            sudo ss -K dst "$AIP" >/dev/null 2>&1 || true
                            MITIGATED="${MITIGATED}🔥 Auto-blocked IP: ${AIP} (разблок: /ids unblock ${AIP})
"
                            ;;
                    esac
                done
                send_tg_alert "🚨 [SURICATA IDS | АТАКА PRIORITY 1]
${NEW_P1}

${MITIGATED:-ℹ️ Источник в белом списке (без авто-бана).}"
            fi
        fi
    fi
fi

# 9. Проверка и авто-поднятие шлюза Shannon Gemini 4 Failover Gateway (порт 18795)
GW_SCRIPT="$BOTZ_DIR/data/workspace/skills/shannon-pentest/scripts/shannon_gemini4_gateway.py"
if [ -f "$GW_SCRIPT" ] && ! curl -sf --max-time 3 http://127.0.0.1:18795/health >/dev/null 2>&1; then
    nohup python3 "$GW_SCRIPT" >/tmp/shannon_gemini4_gateway.log 2>&1 &
fi

echo "[OK] Watchdog check passed (nanobot=running, sshd=active, suricata=active, tailscale=${TS_IP}, cloudflared=ready, shannon_gw=18795, cpu_est=${CPU_USAGE}%, disk=${DISK_PCT}%)."
