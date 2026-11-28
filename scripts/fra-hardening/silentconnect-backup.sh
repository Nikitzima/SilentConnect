#!/usr/bin/env bash
set -euo pipefail
umask 077

BACKUP_DIR="/var/backups/vpn-cluster"
TS=$(date +%Y%m%d_%H%M%S)
mkdir -p "$BACKUP_DIR"

backup_sqlite() {
  local src="$1"
  local name="$2"
  if [[ ! -f "$src" ]]; then
    logger -t silentconnect-backup "SKIP: ${src} not found"
    return 0
  fi
  local tmp="${BACKUP_DIR}/${name}_${TS}.db"
  sqlite3 "$src" ".timeout 10000" ".backup '${tmp}'"
  gzip -f "$tmp"
  chmod 600 "${tmp}.gz"
}

backup_sqlite "/etc/x-ui/x-ui.db" "x-ui"
backup_sqlite "/opt/vpn-shop/data/vpn_shop_replica.db" "vpn_shop_replica"

# Retain 14 days of daily snapshots
find "$BACKUP_DIR" -type f -name '*.db.gz' -mtime +14 -delete
logger -t silentconnect-backup "OK: backups written to ${BACKUP_DIR} (${TS})"
