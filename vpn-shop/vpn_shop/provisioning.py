from __future__ import annotations

import json
import logging
import sqlite3
import time
import uuid
from typing import Any
from urllib.parse import quote, urlsplit, urlunsplit

from .config import Settings
from .security import (
    days_from_now,
    normalize_username,
    now_ts,
    order_to_profile_alias,
    random_alias,
    random_subscription_id,
    to_xui_ms,
)
from .store import Store, default_awg_quota_bytes_for_devices
from .xui_api import XuiApiClient
from .xui_db import XuiDatabase

LOGGER = logging.getLogger(__name__)


TEST_PROFILE_NOTES = "admin_test_24h_auto_delete"
ADMIN_PROFILE_NOTES = "admin_personal_long_lived"
PUBLIC_TRIAL_PROFILE_NOTES = "public_trial_7d_auto_delete"


class Provisioner:
    def __init__(self, settings: Settings, store: Store) -> None:
        self.settings = settings
        self.store = store
        self.xui_api = XuiApiClient(
            panel_url=settings.xui_panel_url,
            username=settings.xui_username,
            password=settings.xui_password,
            verify_tls=settings.xui_verify_tls,
        )
        self.xui_db = XuiDatabase(settings.xui_db_path)

    def _transport_inbound_id(self, transport: str) -> int:
        if transport == "hybrid":
            raise ValueError("Hybrid transport must provision tcp and xhttp separately")
        if transport == "xhttp":
            return self.settings.xui_xhttp_inbound_id
        if transport == "tcp":
            return self.settings.xui_tcp_inbound_id
        raise ValueError(f"Unsupported transport: {transport}")

    def _infer_flow(self, inbound: dict[str, Any]) -> str:
        raw_settings = inbound.get("settings") or ""
        try:
            parsed = json.loads(raw_settings) if isinstance(raw_settings, str) else raw_settings
        except json.JSONDecodeError:
            parsed = {}
        if isinstance(parsed, dict):
            for client in parsed.get("clients") or []:
                flow = client.get("flow")
                if isinstance(flow, str) and flow:
                    return flow
        return ""

    def _build_client(self, inbound: dict[str, Any], *, alias: str, expires_at_s: int, device_limit: int = 0) -> dict[str, Any]:
        protocol = str(inbound.get("protocol") or "")
        client: dict[str, Any] = {
            "enable": True,
            "email": alias,
            "limitIp": max(int(device_limit), 0),
            "totalGB": 0,
            "expiryTime": to_xui_ms(expires_at_s),
            "tgId": 0,
            "subId": random_subscription_id(),
            "reset": 0,
            "comment": "",
        }

        if protocol in {"vless", "vmess"}:
            client["id"] = str(uuid.uuid4())
            flow = self._infer_flow(inbound)
            if flow:
                client["flow"] = flow
        elif protocol == "trojan":
            client["password"] = str(uuid.uuid4())
        elif protocol == "shadowsocks":
            client["password"] = str(uuid.uuid4())
        else:
            raise ValueError(f"Unsupported inbound protocol for provisioning: {protocol}")

        return client

    def _provision_profile(
        self,
        *,
        transport: str,
        duration_days: int,
        profile_mode: str,
        family_label: str | None,
        alias: str | None = None,
        notes: str = "",
        device_limit: int = 0,
    ) -> dict[str, Any]:
        inbound_id = self._transport_inbound_id(transport)
        expires_at_s = days_from_now(int(duration_days))
        alias = alias or family_label or random_alias()

        # Idempotency check: if client already exists in x-ui, reuse it!
        found = self.xui_db.find_client_by_email(alias)
        client = None
        if not found:
            inbound = self.xui_api.get_inbound(inbound_id)
            client = self._build_client(inbound, alias=alias, expires_at_s=expires_at_s, device_limit=device_limit)
            self.xui_api.add_client(inbound_id, client)

            for _ in range(5):
                found = self.xui_db.find_client_by_email(alias)
                if found:
                    break
                time.sleep(0.2)

            if not found:
                try:
                    ib = self.xui_api.get_inbound(inbound_id)
                    raw_st = ib.get("settings") or "{}"
                    st = json.loads(raw_st) if isinstance(raw_st, str) else raw_st
                    for cl in st.get("clients") or []:
                        if cl.get("email") == alias:
                            found = {
                                "inbound_id": inbound_id,
                                "remark": ib.get("remark"),
                                "protocol": ib.get("protocol"),
                                "port": ib.get("port"),
                                "client": cl,
                                "settings": st,
                                "stream_settings": ib.get("streamSettings") or {},
                                "sniffing": ib.get("sniffing") or {},
                            }
                            break
                except Exception:
                    pass

            if not found:
                found = {
                    "inbound_id": inbound_id,
                    "remark": inbound.get("remark"),
                    "protocol": inbound.get("protocol"),
                    "port": inbound.get("port"),
                    "client": client,
                    "settings": {},
                    "stream_settings": {},
                    "sniffing": {},
                }

            try:
                with sqlite3.connect(self.settings.xui_db_path.as_posix(), timeout=5.0) as db_conn:
                    db_row = db_conn.execute("SELECT settings FROM inbounds WHERE id = ?", (inbound_id,)).fetchone()
                    if db_row and db_row[0]:
                        try:
                            db_st = json.loads(db_row[0])
                        except json.JSONDecodeError:
                            db_st = {}
                        existing_clients = db_st.setdefault("clients", [])
                        if not any(c.get("email") == alias for c in existing_clients):
                            existing_clients.append(found["client"])
                            db_conn.execute("UPDATE inbounds SET settings = ? WHERE id = ?", (json.dumps(db_st, ensure_ascii=False), inbound_id))
                            try:
                                db_conn.execute(
                                    """
                                    INSERT INTO client_traffics (inbound_id, enable, email, up, down, total, expiry_time)
                                    VALUES (?, 1, ?, 0, 0, 0, ?)
                                    ON CONFLICT(email) DO UPDATE SET
                                        enable = 1,
                                        inbound_id = excluded.inbound_id,
                                        expiry_time = excluded.expiry_time
                                    """,
                                    (inbound_id, alias, to_xui_ms(expires_at_s)),
                                )
                            except sqlite3.OperationalError:
                                pass
            except sqlite3.Error as exc:
                LOGGER.error("Direct SQLite fallback failed for inbound %s: %s", inbound_id, exc)

        sub_id = found["client"].get("subId") or (client.get("subId") if client else None)
        if not sub_id:
            raise RuntimeError(f"Client {alias} has no subId")

        # Idempotency check: reuse profile if already created in store
        profile = self.store.get_profile_by_xui_email(alias)
        if not profile:
            eff_device_limit = int(device_limit) if int(device_limit or 0) > 0 else 3
            profile = self.store.create_profile(
                xui_inbound_id=inbound_id,
                transport=transport,
                profile_mode=profile_mode,
                family_label=family_label,
                xui_email=alias,
                xui_client_id=found["client"].get("id") or found["client"].get("password") or alias,
                xui_sub_id=str(sub_id),
                expires_at=expires_at_s,
                notes=notes,
                awg_quota_bytes=default_awg_quota_bytes_for_devices(eff_device_limit),
                device_limit=eff_device_limit,
            )

        return {
            "profile": profile,
            "subscription_url": f"{self.settings.subscription_base_url}/{sub_id}",
            "xui_email": alias,
            "sub_id": sub_id,
            "expires_at": expires_at_s,
        }

    def create_profile_for_order(self, order: dict[str, Any]) -> dict[str, Any]:
        order_meta = order.get("meta_json") or {}
        renewal_profile_public_id = str(order_meta.get("renewal_profile_public_id") or "")
        if renewal_profile_public_id:
            res = self.renew_profile(
                profile_public_id=renewal_profile_public_id,
                duration_days=int(order["duration_days"]),
                device_limit=order_meta.get("device_limit"),
            )
            xhttp_renewal_pid = str(
                order_meta.get("renewal_xhttp_profile_public_id")
                or order_meta.get("xhttp_profile_public_id")
                or ""
            ).strip()
            if xhttp_renewal_pid and xhttp_renewal_pid != renewal_profile_public_id:
                xhttp_res = self.renew_profile(
                    profile_public_id=xhttp_renewal_pid,
                    duration_days=int(order["duration_days"]),
                    device_limit=order_meta.get("device_limit"),
                )
                res["xhttp_profile"] = xhttp_res["profile"]
                res["xhttp_sub_id"] = xhttp_res["sub_id"]
            self.store.link_order_profile(order["public_id"], renewal_profile_public_id)
            return res

        raw_device_limit = order_meta.get("device_limit", self.settings.default_device_limit)
        device_limit = int(self.settings.default_device_limit if raw_device_limit is None else raw_device_limit)
        if str(order["transport"]) == "hybrid":
            return self.create_hybrid_profile_for_order(order, device_limit=device_limit)
        alias = order_to_profile_alias(str(order["public_id"]))
        result = self._provision_profile(
            transport=order["transport"],
            duration_days=int(order["duration_days"]),
            profile_mode=order["profile_mode"],
            family_label=order["family_label"],
            alias=alias,
            device_limit=device_limit,
        )
        self.store.link_order_profile(order["public_id"], result["profile"]["public_id"])
        return result

    def create_hybrid_profile_for_order(self, order: dict[str, Any], *, device_limit: int) -> dict[str, Any]:
        order_pub_id = str(order["public_id"])
        tcp_alias = order_to_profile_alias(order_pub_id, suffix="tcp")
        xhttp_alias = order_to_profile_alias(order_pub_id, suffix="xhttp")
        tcp_result: dict[str, Any] | None = None
        try:
            tcp_result = self._provision_profile(
                transport="tcp",
                duration_days=int(order["duration_days"]),
                profile_mode=str(order["profile_mode"]),
                family_label=None,
                alias=tcp_alias,
                device_limit=device_limit,
            )
            xhttp_result = self._provision_profile(
                transport="xhttp",
                duration_days=int(order["duration_days"]),
                profile_mode=str(order["profile_mode"]),
                family_label=None,
                alias=xhttp_alias,
                device_limit=device_limit,
            )
        except Exception as exc:
            LOGGER.warning("Hybrid order provisioning failed, rolling back tcp profile: %s", exc)
            if tcp_result:
                profile = tcp_result.get("profile") or {}
                inbound_id = int(profile.get("xui_inbound_id") or self.settings.xui_tcp_inbound_id)
                delete_keys = [str(profile.get("xui_client_id") or ""), str(tcp_result.get("xui_email") or "")]
                for client_key in [k for k in delete_keys if k]:
                    try:
                        self.xui_api.delete_client(inbound_id, client_key)
                        break
                    except Exception as del_exc:
                        LOGGER.warning("Failed to delete client %s on inbound %s during rollback: %s", client_key, inbound_id, del_exc)
                if profile.get("public_id"):
                    self.store.mark_profile_deleted(str(profile["public_id"]))
            raise

        self.store.link_order_profile(order["public_id"], tcp_result["profile"]["public_id"])
        meta = dict(order.get("meta_json") or {})
        meta.update(
            {
                "hybrid": True,
                "tcp_profile_public_id": tcp_result["profile"]["public_id"],
                "xhttp_profile_public_id": xhttp_result["profile"]["public_id"],
                "tcp_sub_id": tcp_result["sub_id"],
                "xhttp_sub_id": xhttp_result["sub_id"],
                "xhttp_profile_public_id_for_cleanup": xhttp_result["profile"]["public_id"],
            }
        )
        self.store.update_order_meta(order["public_id"], meta)
        return {
            "profile": tcp_result["profile"],
            "xhttp_profile": xhttp_result["profile"],
            "subscription_url": "",
            "tcp_sub_id": tcp_result["sub_id"],
            "xhttp_sub_id": xhttp_result["sub_id"],
            "expires_at": min(int(tcp_result["expires_at"]), int(xhttp_result["expires_at"])),
        }

    def create_test_profile(self, transport: str) -> dict[str, Any]:
        return self._provision_profile(
            transport=transport,
            duration_days=1,
            profile_mode="anonymous",
            family_label=None,
            notes=TEST_PROFILE_NOTES,
        )

    def create_hybrid_test_profile(self) -> dict[str, Any]:
        alias_prefix = random_alias(prefix="hybrid-test", size=6)
        tcp_result: dict[str, Any] | None = None
        try:
            tcp_result = self._provision_profile(
                transport="tcp",
                duration_days=1,
                profile_mode="anonymous",
                family_label=None,
                alias=f"{alias_prefix}-tcp",
                notes=TEST_PROFILE_NOTES,
            )
            xhttp_result = self._provision_profile(
                transport="xhttp",
                duration_days=1,
                profile_mode="anonymous",
                family_label=None,
                alias=f"{alias_prefix}-xhttp",
                notes=TEST_PROFILE_NOTES,
            )
        except Exception as exc:
            LOGGER.warning("Hybrid test provisioning failed, rolling back tcp profile: %s", exc)
            if tcp_result:
                profile = tcp_result.get("profile") or {}
                inbound_id = int(profile.get("xui_inbound_id") or self.settings.xui_tcp_inbound_id)
                delete_keys = [str(profile.get("xui_client_id") or ""), str(tcp_result.get("xui_email") or "")]
                for client_key in [k for k in delete_keys if k]:
                    try:
                        self.xui_api.delete_client(inbound_id, client_key)
                        break
                    except Exception as del_exc:
                        LOGGER.warning("Failed to delete client %s on inbound %s during rollback: %s", client_key, inbound_id, del_exc)
                if profile.get("public_id"):
                    self.store.mark_profile_deleted(str(profile["public_id"]))
            raise

        return {
            "tcp": tcp_result,
            "xhttp": xhttp_result,
            "tcp_sub_id": tcp_result["sub_id"],
            "xhttp_sub_id": xhttp_result["sub_id"],
            "expires_at": min(int(tcp_result["expires_at"]), int(xhttp_result["expires_at"])),
        }

    def renew_profile(self, profile_public_id: str, duration_days: int, device_limit: int | None = None) -> dict[str, Any]:
        profile = self.store.get_profile(profile_public_id)
        if not profile or profile.get("status") == "deleted":
            raise RuntimeError(f"Profile {profile_public_id} is not renewable")
        notes = str(profile.get("notes") or "").lower()
        if "admin_personal" not in notes and not str(profile.get("xui_email") or "").startswith("admin-") and (profile.get("notes") in {TEST_PROFILE_NOTES, PUBLIC_TRIAL_PROFILE_NOTES} or "trial" in notes or "test" in notes or "auto_delete" in notes):
            raise RuntimeError(f"Trial profile {profile_public_id} is not renewable")

        found = self.xui_db.find_client_by_email(str(profile["xui_email"]))
        if not found:
            raise RuntimeError(f"Profile {profile_public_id} is absent in x-ui.db")

        client = dict(found["client"])
        client_expiry_ms = int(client.get("expiryTime") or 0)
        client_expiry_s = client_expiry_ms // 1000 if client_expiry_ms > 0 else 0
        base_expires_at = max(now_ts(), int(profile.get("expires_at") or 0), client_expiry_s)
        new_expires_at = base_expires_at + int(duration_days) * 24 * 3600
        client["expiryTime"] = to_xui_ms(new_expires_at)
        client["enable"] = True
        if device_limit is not None:
            client["limitIp"] = max(int(device_limit), 0)

        client_key = str(client.get("id") or client.get("password") or profile.get("xui_client_id") or "")
        if not client_key:
            raise RuntimeError(f"Profile {profile_public_id} has no x-ui client key")

        inbound_id = int(found.get("inbound_id") or profile["xui_inbound_id"])
        try:
            self.xui_api.update_client(inbound_id, client_key, client)
        except Exception:
            pass
        self.xui_db.update_client_expiry_direct(inbound_id, str(profile["xui_email"]), to_xui_ms(new_expires_at), enable=True, device_limit=device_limit)
        updated_profile = self.store.extend_profile(profile_public_id, new_expires_at, device_limit=device_limit)
        sub_id = str(client.get("subId") or "")
        if not sub_id:
            raise RuntimeError(f"Profile {profile_public_id} has no subId in x-ui.db")
        return {
            "profile": updated_profile,
            "subscription_url": f"{self.settings.subscription_base_url}/{sub_id}",
            "xui_email": profile["xui_email"],
            "sub_id": sub_id,
            "expires_at": new_expires_at,
        }

    def set_profile_enabled(self, profile_public_id: str, enabled: bool) -> dict[str, Any]:
        profile = self.store.get_profile(profile_public_id)
        if not profile or profile.get("status") == "deleted":
            raise RuntimeError(f"Profile {profile_public_id} is absent or deleted")

        found = self.xui_db.find_client_by_email(str(profile["xui_email"]))
        if not found:
            raise RuntimeError(f"Profile {profile_public_id} is absent in x-ui.db")

        client = dict(found["client"])
        client["enable"] = bool(enabled)
        client_key = str(client.get("id") or client.get("password") or profile.get("xui_client_id") or "")
        if not client_key:
            raise RuntimeError(f"Profile {profile_public_id} has no x-ui client key")

        inbound_id = int(found.get("inbound_id") or profile["xui_inbound_id"])
        try:
            self.xui_api.update_client(inbound_id, client_key, client)
        except Exception:
            pass
        self.xui_db.update_client_expiry_direct(
            inbound_id,
            str(profile["xui_email"]),
            int(client.get("expiryTime") or to_xui_ms(profile.get("expires_at") or 0)),
            enable=bool(enabled),
        )

        return {
            "profile": profile,
            "xui_email": profile["xui_email"],
            "inbound_id": inbound_id,
            "enabled": bool(enabled),
        }

    def create_public_trial_profile(self, user: dict[str, Any], transport: str = "tcp") -> dict[str, Any]:
        username = normalize_username(user.get("username"))
        user_id = int(user.get("id") or 0)
        alias_prefix = f"trial-{username}" if username else f"trial-id{user_id}"
        return self._provision_profile(
            transport=transport,
            duration_days=7,
            profile_mode="anonymous",
            family_label=None,
            alias=random_alias(prefix=alias_prefix, size=6),
            notes=PUBLIC_TRIAL_PROFILE_NOTES,
            device_limit=self.settings.default_device_limit,
        )

    def create_admin_profile(self, transport: str, user: dict[str, Any]) -> dict[str, Any]:
        username = normalize_username(user.get("username"))
        user_id = int(user.get("id") or 0)
        alias_prefix = f"admin-{username}" if username else f"admin-id{user_id}"
        family_label = random_alias(prefix=alias_prefix, size=6)
        return self._provision_profile(
            transport=transport,
            duration_days=36500,
            profile_mode="family",
            family_label=family_label,
            notes=ADMIN_PROFILE_NOTES,
        )


def subscription_setup_url(subscription_url: str) -> str:
    """Convert a JSON subscription URL (/json/<sub_id>) into a 1-click import URL (/import/<sub_id>)."""
    parsed = urlsplit(subscription_url)
    parts = [segment for segment in parsed.path.split("/") if segment]
    if len(parts) >= 3:
        sub_id = parts[-1]
        base_parts = parts[:-2]
        import_path = "/" + "/".join([*base_parts, "import", quote(sub_id, safe="~")])
    elif len(parts) == 2:
        import_path = f"/{parts[0]}/import/{quote(parts[1], safe='~')}"
    else:
        sub_id = parts[-1] if parts else ""
        import_path = f"/import/{quote(sub_id, safe='~')}"
    return urlunsplit((parsed.scheme, parsed.netloc, import_path, "", ""))


def revoke_profile_access(store: Store, xui_db: XuiDatabase | None, profile_id: str) -> None:
    """Revoke profile in store, disable AWG slots, and deactivate client in X-UI."""
    try:
        store.mark_profile_expired(profile_id)
    except Exception as exc:
        LOGGER.warning("Could not mark profile %s expired: %s", profile_id, exc)

    try:
        slots = store.list_awg_slots(profile_id)
        for s in slots:
            store.set_awg_slot_enabled(s["id"], False)
    except Exception as exc:
        LOGGER.warning("Could not disable AWG slots for profile %s: %s", profile_id, exc)

    try:
        if xui_db is not None:
            prof = store.get_profile(profile_id)
            if prof and prof.get("xui_email"):
                xui_db.update_client_expiry_direct(
                    inbound_id=int(prof.get("xui_inbound_id") or 2),
                    email=str(prof["xui_email"]),
                    new_expiry_ms=1,
                    enable=False,
                )
    except Exception as exc:
        LOGGER.warning("Could not disable X-UI client for profile %s: %s", profile_id, exc)


def revoke_order_profiles(
    store: Store,
    xui_db: XuiDatabase | None,
    order: dict[str, Any],
    *,
    revoke_fn: Any = None,
) -> list[str]:
    """Resolve and revoke ALL profile public_ids linked to an order (including hybrid TCP + XHTTP).

    Never passes numeric primary keys (prof['id'] or order['provisioned_profile_id']).
    """
    profile_public_ids: list[str] = []
    seen: set[str] = set()

    def _add(candidate: Any) -> None:
        pid = str(candidate or "").strip()
        if not pid or pid.isdigit() or pid in seen:
            return
        seen.add(pid)
        profile_public_ids.append(pid)

    order_public_id = str(order.get("public_id") or "").strip()
    if order_public_id:
        prof = store.get_profile_for_order(order_public_id)
        if prof:
            _add(prof.get("public_id"))

    meta = order.get("meta_json")
    if isinstance(meta, dict):
        for key in (
            "profile_public_id",
            "tcp_profile_public_id",
            "xhttp_profile_public_id",
            "renewal_profile_public_id",
            "renewal_xhttp_profile_public_id",
        ):
            _add(meta.get(key))

    for pid in profile_public_ids:
        if revoke_fn is not None:
            revoke_fn(pid)
        else:
            revoke_profile_access(store, xui_db, pid)
    return profile_public_ids
