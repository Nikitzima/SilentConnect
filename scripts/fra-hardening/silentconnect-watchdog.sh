#!/usr/bin/env bash
set -u

ENV_FILE="/opt/vpn-shop/.env"
BOT_TOKEN=""
ADMIN_IDS=""
if [[ -f "$ENV_FILE" ]]; then
  BOT_TOKEN=$(grep -E '^TELEGRAM_BOT_TOKEN=' "$ENV_FILE" | head -n1 | cut -d= -f2- | tr -d "\"' \r")
  ADMIN_IDS=$(grep -E '^ADMIN_TG_IDS=' "$ENV_FILE" | head -n1 | cut -d= -f2- | tr -d "\"' \r")
fi

notify_tg() {
  local msg="$1"
  [[ -z "$BOT_TOKEN" || -z "$ADMIN_IDS" ]] && return 0
  IFS=',' read -ra IDS <<< "$ADMIN_IDS"
  for cid in "${IDS[@]}"; do
    cid=$(echo "$cid" | tr -d ' ')
    [[ -z "$cid" ]] && continue
    curl -fsS -m 6 -X POST "https://api.telegram.org/bot${BOT_TOKEN}/sendMessage" \
      -d "chat_id=${cid}" \
      --data-urlencode "text=${msg}" >/dev/null 2>&1 || true
  done
}

if [[ "${1:-}" == "--test-alert" ]]; then
  ts=$(date '+%Y-%m-%d %H:%M:%S UTC')
  notify_tg "✅ SilentConnect FRA Watchdog активирован (${ts}). Мониторинг каждые 30 сек: subjson, vpn-shop-web, bot, caddy, x-ui, диск."
  exit 0
fi

check_http_and_heal() {
  local svc="$1"
  local url="$2"
  # Startup grace period (60s): don't kill a service that is still running initial Turso replica sync
  local pid uptime_s
  pid=$(systemctl show -p MainPID --value "$svc" 2>/dev/null || echo 0)
  if [[ "$pid" =~ ^[0-9]+$ ]] && (( pid > 0 )); then
    uptime_s=$(ps -o etimes= -p "$pid" 2>/dev/null | tr -dc '0-9' || echo 999)
    if [[ -n "$uptime_s" ]] && (( uptime_s < 60 )); then
      return 0
    fi
  fi
  if curl -fsS -m 4 "$url" >/dev/null 2>&1; then
    return 0
  fi
  sleep 3
  if curl -fsS -m 4 "$url" >/dev/null 2>&1; then
    return 0
  fi
  local ts
  ts=$(date '+%Y-%m-%d %H:%M:%S UTC')
  logger -t silentconnect-watchdog "CRITICAL: ${svc} (${url}) hung/unresponsive; restarting"
  systemctl restart "$svc"
  sleep 8
  if curl -fsS -m 5 "$url" >/dev/null 2>&1; then
    notify_tg "⚠️ Watchdog FRA: ${svc} завис (${url} не отвечал) и был автоматически перезапущен в ${ts}. Статус: OK."
  else
    notify_tg "🚨 Watchdog FRA: ${svc} завис (${url}) и НЕ поднялся после рестарта в ${ts}! Требуется проверка."
  fi
}

check_unit_and_heal() {
  local svc="$1"
  if systemctl is-active --quiet "$svc"; then
    return 0
  fi
  sleep 3
  if systemctl is-active --quiet "$svc"; then
    return 0
  fi
  local ts
  ts=$(date '+%Y-%m-%d %H:%M:%S UTC')
  logger -t silentconnect-watchdog "CRITICAL: ${svc} is not active; restarting"
  systemctl restart "$svc"
  sleep 5
  if systemctl is-active --quiet "$svc"; then
    notify_tg "⚠️ Watchdog FRA: ${svc} упал и был автоматически перезапущен в ${ts}. Статус: OK."
  else
    notify_tg "🚨 Watchdog FRA: ${svc} упал и НЕ поднялся после рестарта в ${ts}! Требуется проверка."
  fi
}

check_disk() {
  local pct
  pct=$(df --output=pcent / | tail -n1 | tr -dc '0-9')
  [[ -z "$pct" ]] && return 0
  if (( pct >= 85 )); then
    local stamp="/run/silentconnect-disk-alert.ts"
    local now prev=0
    now=$(date +%s)
    [[ -f "$stamp" ]] && prev=$(cat "$stamp" 2>/dev/null || echo 0)
    if (( now - prev >= 21600 )); then
      echo "$now" > "$stamp"
      notify_tg "⚠️ Watchdog FRA: диск / заполнен на ${pct}%! Проверьте логи и бэкапы."
    fi
  fi
}

check_http_and_heal "subjson.service" "http://127.0.0.1:3088/healthz"
check_http_and_heal "vpn-shop-web.service" "http://127.0.0.1:3090/"
check_unit_and_heal "vpn-shop-silentconnect.service"
check_unit_and_heal "caddy.service"
check_unit_and_heal "x-ui.service"
check_disk
