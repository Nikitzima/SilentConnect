"""AWG reconcile: синхронизация пиров с жизненным циклом подписок на всех серверах (NL и FI).

Каждые 10 минут:
  - истёк срок подписки (x-ui) -> пир удаляется
  - трафик пира >= 500 ГБ за период (30 дней от даты привязки) -> пир удаляется
    до конца периода, потом возвращается
  - подписка продлена (срок снова в будущем) -> пир возвращается
Ручные пиры (админ, дядя) в БД отсутствуют - не трогаются.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import awg_manager
from .awg_manager import _dex
from .xui_db import XuiDatabase

QUOTA_GB = int(os.environ.get("AWG_MONTHLY_QUOTA_GB", 500))
QUOTA_BYTES = QUOTA_GB * 1024 ** 3
PERIOD_DAYS = 30
XUI_DB = Path(os.environ.get("XUI_DB_PATH", "/etc/x-ui/x-ui.db"))


def log(msg: str) -> None:
    print(f"[awg-reconcile] {datetime.now(timezone.utc).strftime('%H:%M:%S')} {msg}", flush=True)


def ensure_torrent_block(server_code: str = "nl") -> None:
    """DPI-блок BitTorrent/DHT в FORWARD контейнера на указанном сервере (идемпотентно)."""
    rules = [
        ("BitTorrent protocol", "tcp"),
        ("d1:ad2:id20:", "udp"),   # DHT announce
        ("BT-SEARCH", "udp"),      # LSD
    ]
    try:
        existing = _dex("iptables -S FORWARD", server_code=server_code)
        for sig, proto in rules:
            if sig not in existing:
                _dex(
                    f"iptables -I FORWARD 1 -p {proto} -m string --string '{sig}' --algo bm -j REJECT --reject-with icmp-port-unreachable",
                    server_code=server_code,
                )
    except Exception as exc:
        log(f"[{server_code.upper()}] warn: could not set torrent block: {exc}")


AUTO_READD_REASONS = frozenset({"subscription expired", "quota exhausted"})


def main() -> None:
    awg_manager.ensure_table()

    # Deduplicate server aliases pointing to the same (mode, host, container) — e.g. 'pl' -> 'de'
    unique_servers: list[str] = []
    seen_targets: dict[tuple[str, str, str], str] = {}
    server_canonical: dict[str, str] = {}
    for srv_code, cfg in awg_manager.SERVERS.items():
        target_key = (
            str(cfg.get("mode") or cfg.get("exec_mode") or "local"),
            str(cfg.get("host") or cfg.get("ssh_host") or ""),
            str(cfg.get("container") or ""),
        )
        if target_key in seen_targets:
            server_canonical[srv_code] = seen_targets[target_key]
        else:
            seen_targets[target_key] = srv_code
            server_canonical[srv_code] = srv_code
            unique_servers.append(srv_code)

    for srv in unique_servers:
        ensure_torrent_block(srv)

    xui = XuiDatabase(XUI_DB)
    now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
    now_s = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    transfers: dict[str, dict[str, tuple[int, int]]] = {}
    for srv in unique_servers:
        try:
            transfers[srv] = awg_manager.peer_transfer(srv)
        except Exception as exc:
            log(f"[{srv.upper()}] error getting peer transfer: {exc}")
            transfers[srv] = {}

    actions = 0

    for peer in awg_manager.all_peers(active_only=False):
        sub_id = peer["sub_id"]
        server_code = peer.get("server_code") or "nl"
        pub = peer["public_key"]

        client = xui.find_client_by_sub_id(sub_id)
        if not client:
            if peer["active"]:
                try:
                    awg_manager.remove_peer(sub_id, "client missing", server_code=server_code)
                    log(f"[{server_code.upper()}] {sub_id}: пир удалён (клиент исчез из панели)")
                    actions += 1
                except Exception as exc:
                    log(f"[{server_code.upper()}] error removing missing peer {sub_id}: {exc}")
            continue

        client_obj = client.get("client") or {}
        if not client_obj.get("enable", True):
            if peer["active"]:
                try:
                    awg_manager.remove_peer(sub_id, "client disabled", server_code=server_code)
                    log(f"[{server_code.upper()}] {sub_id}: пир удалён (клиент отключён в панели)")
                    actions += 1
                except Exception as exc:
                    log(f"[{server_code.upper()}] error removing disabled peer {sub_id}: {exc}")
            continue

        email = str(client_obj.get("email") or "")
        traffic = xui.get_client_traffic(email) if email else None
        expiry_ms = int((traffic or {}).get("expiry_time") or 0)
        expired = 0 < expiry_ms < now_ms

        canonical_srv = server_canonical.get(server_code, server_code)
        srv_transfer = transfers.get(canonical_srv, {})
        last_rx = int(peer.get("last_rx") or 0)
        last_tx = int(peer.get("last_tx") or 0)
        rx, tx = srv_transfer.get(pub, (last_rx, last_tx))
        d_rx = rx if rx < last_rx else rx - last_rx
        d_tx = tx if tx < last_tx else tx - last_tx
        used = peer["bytes_used"] + d_rx + d_tx
        if rx != last_rx or tx != last_tx:
            awg_manager.set_counters(sub_id, rx, tx, server_code=server_code)

        period_start = peer["period_start"]
        try:
            period_age_days = (
                datetime.now(timezone.utc)
                - datetime.strptime(period_start, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            ).days
        except ValueError:
            period_age_days = 0

        quota_exhausted = used >= QUOTA_BYTES
        period_over = period_age_days >= PERIOD_DAYS

        try:
            if expired:
                if peer["active"]:
                    awg_manager.remove_peer(sub_id, "subscription expired", server_code=server_code)
                    awg_manager.set_usage(sub_id, used, server_code=server_code)
                    log(f"[{server_code.upper()}] {sub_id}: пир удалён (подписка истекла)")
                    actions += 1
                continue

            if quota_exhausted and not period_over:
                if peer["active"]:
                    awg_manager.remove_peer(sub_id, "quota exhausted", server_code=server_code)
                    awg_manager.set_usage(sub_id, used, server_code=server_code)
                    log(f"[{server_code.upper()}] {sub_id}: пир удалён (квота {used / 1024 ** 3:.1f} ГБ исчерпана)")
                    actions += 1
                continue

            if not peer["active"]:
                inactive_reason = str(peer.get("inactive_reason") or "").strip().lower()
                if inactive_reason in AUTO_READD_REASONS:
                    awg_manager.readd_peer(sub_id, server_code=server_code)
                    log(f"[{server_code.upper()}] {sub_id}: пир возвращён (подписка активна)")
                    actions += 1
                else:
                    log(f"[{server_code.upper()}] {sub_id}: пропуск авто-возврата (reason={inactive_reason!r})")
                    continue

            if period_over:
                awg_manager.set_period(sub_id, now_s, server_code=server_code)
                log(f"[{server_code.upper()}] {sub_id}: новый период, счётчик трафика сброшен")
                actions += 1
            elif d_rx > 0 or d_tx > 0:
                awg_manager.set_usage(sub_id, used, server_code=server_code)
        except Exception as exc:
            log(f"[{server_code.upper()}] error reconciling peer {sub_id}: {exc}")

    log(f"готово, действий: {actions}")


if __name__ == "__main__":
    main()
