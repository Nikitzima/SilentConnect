from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
import json
import logging
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable, Iterator

LOGGER = logging.getLogger("vpn_shop.store")

from .security import (
    hash_secret,
    hash_secret_candidates,
    hash_token,
    hash_token_candidates,
    derive_sub_order_token,
    derive_sub_order_token_candidates,
    constant_time_equals,
    masked_code,
    now_ts,
    public_id,
    random_code,
)

try:
    from .libsql_replica import LibsqlReplicaManager, HAS_LIBSQL
except ImportError:
    LibsqlReplicaManager = None
    HAS_LIBSQL = False

PUBLIC_ID_RE = re.compile(r"^(ord|prf)_[a-z0-9_-]{6,36}$")
XUI_SUB_ID_RE = re.compile(r"^[A-Za-z0-9._:@-]{6,64}$")
_MISS_SYNC_MAX_ENTRIES = 5_000


SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS chat_sessions (
  chat_id TEXT PRIMARY KEY,
  scope TEXT NOT NULL,
  state TEXT NOT NULL,
  context_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS invite_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code_hash TEXT NOT NULL UNIQUE,
  code_preview TEXT NOT NULL,
  purpose TEXT NOT NULL DEFAULT 'storefront',
  max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  note TEXT
);

CREATE TABLE IF NOT EXISTS promo_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code_hash TEXT NOT NULL UNIQUE,
  code_preview TEXT NOT NULL,
  promo_type TEXT NOT NULL DEFAULT 'fixed',
  transport TEXT NOT NULL,
  duration_days INTEGER NOT NULL,
  duration_months INTEGER,
  discount_percent INTEGER NOT NULL,
  fixed_price_rub INTEGER,
  device_limit INTEGER NOT NULL DEFAULT 3,
  profile_mode TEXT NOT NULL,
  family_label TEXT,
  max_uses INTEGER NOT NULL DEFAULT 1,
  used_count INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_id TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  transport TEXT NOT NULL,
  duration_days INTEGER NOT NULL,
  profile_mode TEXT NOT NULL,
  family_label TEXT,
  base_price_rub INTEGER NOT NULL,
  final_price_rub INTEGER NOT NULL,
  promo_id INTEGER,
  invite_id INTEGER,
  customer_chat_id TEXT,
  customer_email TEXT NOT NULL DEFAULT '',
  manager_chat_id TEXT,
  manager_message_id INTEGER,
  privacy_ack INTEGER NOT NULL DEFAULT 0,
  loss_policy_ack INTEGER NOT NULL DEFAULT 0,
  terms_version TEXT NOT NULL,
  provisioned_profile_id INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  closed_at INTEGER,
  meta_json TEXT NOT NULL DEFAULT '{}',
  external_id TEXT,
  FOREIGN KEY (promo_id) REFERENCES promo_codes(id),
  FOREIGN KEY (invite_id) REFERENCES invite_tokens(id),
  FOREIGN KEY (provisioned_profile_id) REFERENCES profiles(id)
);

CREATE INDEX IF NOT EXISTS ix_open_orders_promo
  ON orders(promo_id, status) WHERE promo_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_open_orders_invite
  ON orders(invite_id) WHERE invite_id IS NOT NULL
  AND status IN ('waiting_payment', 'auto_provision');

CREATE UNIQUE INDEX IF NOT EXISTS uq_orders_external_id
  ON orders(external_id) WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  public_id TEXT NOT NULL UNIQUE,
  xui_inbound_id INTEGER NOT NULL,
  transport TEXT NOT NULL,
  profile_mode TEXT NOT NULL,
  family_label TEXT,
  xui_email TEXT NOT NULL UNIQUE,
  xui_client_id TEXT NOT NULL,
  xui_sub_id TEXT,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_renewed_at INTEGER,
  deleted_at INTEGER,
  notes TEXT,
  awg_quota_bytes INTEGER NOT NULL DEFAULT 0,
  awg_used_bytes INTEGER NOT NULL DEFAULT 0,
  awg_reset_at INTEGER,
  device_limit INTEGER NOT NULL DEFAULT 3,
  xui_traffic_baseline INTEGER NOT NULL DEFAULT 0,
  xui_reset_at INTEGER
);

CREATE TABLE IF NOT EXISTS profile_owners (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  profile_public_id TEXT NOT NULL UNIQUE,
  user_id TEXT NOT NULL,
  chat_id TEXT NOT NULL,
  source_order_public_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (profile_public_id) REFERENCES profiles(public_id)
);

CREATE INDEX IF NOT EXISTS idx_profile_owners_user_id
  ON profile_owners(user_id, updated_at);

CREATE TABLE IF NOT EXISTS profile_reminders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  profile_public_id TEXT NOT NULL,
  reminder_kind TEXT NOT NULL,
  sent_at INTEGER NOT NULL,
  UNIQUE(profile_public_id, reminder_kind),
  FOREIGN KEY (profile_public_id) REFERENCES profiles(public_id)
);

CREATE INDEX IF NOT EXISTS idx_profile_reminders_profile
  ON profile_reminders(profile_public_id, reminder_kind);

CREATE TABLE IF NOT EXISTS admin_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action_type TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_public_id TEXT NOT NULL,
  actor TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS telegram_users (
  user_id TEXT PRIMARY KEY,
  chat_id TEXT NOT NULL,
  username TEXT,
  first_name TEXT,
  last_name TEXT,
  is_bot INTEGER NOT NULL DEFAULT 0,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trial_redemptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL UNIQUE,
  chat_id TEXT NOT NULL,
  status TEXT NOT NULL,
  transport TEXT NOT NULL DEFAULT 'tcp',
  order_public_id TEXT,
  profile_public_id TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  delivered_at INTEGER,
  meta_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS referrers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL UNIQUE,
  chat_id TEXT NOT NULL,
  code TEXT NOT NULL UNIQUE,
  commission_percent INTEGER NOT NULL DEFAULT 10,
  status TEXT NOT NULL DEFAULT 'active',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS referral_attributions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_id INTEGER NOT NULL,
  referred_user_id TEXT NOT NULL UNIQUE,
  referred_chat_id TEXT NOT NULL,
  source_code TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  first_order_public_id TEXT,
  FOREIGN KEY (referrer_id) REFERENCES referrers(id)
);

CREATE TABLE IF NOT EXISTS referral_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_id INTEGER NOT NULL,
  referred_user_id TEXT NOT NULL,
  order_public_id TEXT NOT NULL UNIQUE,
  base_amount_rub INTEGER NOT NULL,
  amount_rub INTEGER NOT NULL,
  commission_percent INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  created_at INTEGER NOT NULL,
  paid_at INTEGER,
  payout_id INTEGER,
  meta_json TEXT NOT NULL DEFAULT '{}',
  FOREIGN KEY (referrer_id) REFERENCES referrers(id)
);

CREATE TABLE IF NOT EXISTS referral_payouts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  referrer_id INTEGER NOT NULL,
  amount_rub INTEGER NOT NULL,
  actor TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  meta_json TEXT NOT NULL DEFAULT '{}',
  FOREIGN KEY (referrer_id) REFERENCES referrers(id)
);

CREATE TABLE IF NOT EXISTS webhook_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  gateway TEXT NOT NULL,
  event_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  order_public_id TEXT,
  processed_at INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'processed',
  payload_sha256 TEXT,
  attempts INTEGER NOT NULL DEFAULT 1,
  last_error TEXT,
  updated_at INTEGER,
  UNIQUE(gateway, event_id)
);

-- Append-only journal of every order state transition (who / when / why).
CREATE TABLE IF NOT EXISTS order_state_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_public_id TEXT NOT NULL,
  from_status TEXT,
  to_status TEXT NOT NULL,
  actor TEXT NOT NULL,
  reason TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_order_state_log_order ON order_state_log(order_public_id, id);

-- Ledger of *manual* payment confirmations. One row per order (UNIQUE) gives
-- hard idempotency: a second confirm can never provision twice.
CREATE TABLE IF NOT EXISTS payment_confirmations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_public_id TEXT NOT NULL UNIQUE,
  idempotency_key TEXT NOT NULL UNIQUE,
  confirmed_by TEXT NOT NULL,
  confirmed_by_id TEXT,
  amount_rub INTEGER NOT NULL,
  expected_amount_rub INTEGER NOT NULL,
  method TEXT NOT NULL DEFAULT 'manual_sbp',
  reference TEXT,
  status TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  finalized_at INTEGER,
  error TEXT,
  meta_json TEXT NOT NULL DEFAULT '{}'
);

-- Hashed single-use magic links for the self-service cabinet.
CREATE TABLE IF NOT EXISTS magic_links (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_hash TEXT NOT NULL UNIQUE,
  email TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  request_ip TEXT
);
CREATE TABLE IF NOT EXISTS awg_slots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  profile_public_id TEXT NOT NULL,
  slot_index INTEGER NOT NULL,
  slot_label TEXT NOT NULL,
  public_key TEXT NOT NULL UNIQUE,
  private_key_enc TEXT NOT NULL,
  preshared_key TEXT,
  client_ip TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  server_code TEXT NOT NULL DEFAULT 'nl',
  FOREIGN KEY (profile_public_id) REFERENCES profiles(public_id),
  UNIQUE(profile_public_id, slot_index, server_code)
);

CREATE INDEX IF NOT EXISTS ix_awg_slots_profile ON awg_slots(profile_public_id);
CREATE INDEX IF NOT EXISTS ix_awg_slots_public_key ON awg_slots(public_key);
CREATE INDEX IF NOT EXISTS ix_awg_slots_client_ip ON awg_slots(client_ip);
CREATE UNIQUE INDEX IF NOT EXISTS uq_awg_slots_server_ip ON awg_slots(server_code, client_ip);

CREATE TABLE IF NOT EXISTS awg_traffic_ledger (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  node_id TEXT NOT NULL,
  slot_id INTEGER,
  profile_public_id TEXT NOT NULL,
  delta_rx_bytes INTEGER NOT NULL DEFAULT 0,
  delta_tx_bytes INTEGER NOT NULL DEFAULT 0,
  collected_at INTEGER NOT NULL,
  FOREIGN KEY (slot_id) REFERENCES awg_slots(id) ON DELETE SET NULL,
  FOREIGN KEY (profile_public_id) REFERENCES profiles(public_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS ix_awg_traffic_ledger_profile ON awg_traffic_ledger(profile_public_id, collected_at);
CREATE INDEX IF NOT EXISTS ix_awg_traffic_ledger_slot ON awg_traffic_ledger(slot_id);
CREATE INDEX IF NOT EXISTS ix_awg_traffic_ledger_node ON awg_traffic_ledger(node_id, collected_at);

CREATE TABLE IF NOT EXISTS openflux_slots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  profile_public_id TEXT NOT NULL UNIQUE,
  slot_label TEXT NOT NULL DEFAULT 'Белые списки (OpenFlux)',
  status TEXT NOT NULL DEFAULT 'uninitialized',
  active_server TEXT DEFAULT NULL,
  active_doc_name TEXT DEFAULT NULL,
  active_doc_url TEXT DEFAULT NULL,
  active_container_name TEXT DEFAULT NULL,
  pending_server TEXT DEFAULT NULL,
  pending_doc_name TEXT DEFAULT NULL,
  pending_doc_url TEXT DEFAULT NULL,
  pending_container_name TEXT DEFAULT NULL,
  pending_started_at INTEGER DEFAULT NULL,
  room_created_at INTEGER DEFAULT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  FOREIGN KEY (profile_public_id) REFERENCES profiles(public_id)
);
CREATE INDEX IF NOT EXISTS ix_openflux_slots_profile ON openflux_slots(profile_public_id);
CREATE INDEX IF NOT EXISTS ix_openflux_slots_status ON openflux_slots(status);

CREATE TABLE IF NOT EXISTS cluster_leases (
  lease_name TEXT PRIMARY KEY,
  holder_node TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  applied_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS profile_email_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sub_id TEXT NOT NULL,
  profile_id INTEGER NOT NULL,
  old_email TEXT,
  new_email TEXT NOT NULL,
  changed_at INTEGER NOT NULL,
  client_ip TEXT
);

CREATE INDEX IF NOT EXISTS ix_orders_customer_status ON orders(customer_chat_id, status);
CREATE INDEX IF NOT EXISTS ix_orders_status_created ON orders(status, created_at);
CREATE INDEX IF NOT EXISTS ix_profiles_status_expires ON profiles(status, expires_at);
CREATE INDEX IF NOT EXISTS ix_profiles_status_awg_reset ON profiles(status, awg_reset_at);
CREATE INDEX IF NOT EXISTS ix_profiles_xui_sub_id ON profiles(xui_sub_id);
CREATE INDEX IF NOT EXISTS ix_profiles_xui_client_id ON profiles(xui_client_id);
CREATE INDEX IF NOT EXISTS ix_orders_customer_email ON orders(customer_email);
CREATE INDEX IF NOT EXISTS ix_orders_customer_email_lower ON orders(LOWER(customer_email));
CREATE INDEX IF NOT EXISTS ix_orders_provisioned_profile ON orders(provisioned_profile_id);
CREATE INDEX IF NOT EXISTS ix_orders_manager_msg ON orders(manager_chat_id, manager_message_id);
CREATE INDEX IF NOT EXISTS ix_referral_attributions_referrer ON referral_attributions(referrer_id);
CREATE INDEX IF NOT EXISTS ix_referral_ledger_referrer_status ON referral_ledger(referrer_id, status);
CREATE INDEX IF NOT EXISTS ix_referral_payouts_referrer ON referral_payouts(referrer_id);
CREATE INDEX IF NOT EXISTS idx_email_changes_sub_time ON profile_email_changes(sub_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_email_changes_prof_time ON profile_email_changes(profile_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_email_changes_ip_time ON profile_email_changes(client_ip, changed_at);
CREATE INDEX IF NOT EXISTS ix_magic_links_email_expires ON magic_links(email, expires_at);
CREATE INDEX IF NOT EXISTS ix_magic_links_created_ip ON magic_links(created_at, request_ip);
CREATE INDEX IF NOT EXISTS ix_magic_links_expires ON magic_links(expires_at);
CREATE INDEX IF NOT EXISTS ix_admin_actions_lookup ON admin_actions(action_type, target_type, target_public_id, created_at DESC);
"""

IDEMPOTENT_SCHEMA_ENSURE = """
CREATE TABLE IF NOT EXISTS profile_email_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  sub_id TEXT NOT NULL,
  profile_id INTEGER NOT NULL,
  old_email TEXT,
  new_email TEXT NOT NULL,
  changed_at INTEGER NOT NULL,
  client_ip TEXT
);
CREATE INDEX IF NOT EXISTS ix_profiles_status_awg_reset ON profiles(status, awg_reset_at);
CREATE INDEX IF NOT EXISTS ix_profiles_xui_sub_id ON profiles(xui_sub_id);
CREATE INDEX IF NOT EXISTS ix_profiles_xui_client_id ON profiles(xui_client_id);
CREATE INDEX IF NOT EXISTS ix_orders_customer_email_lower ON orders(LOWER(customer_email));
CREATE INDEX IF NOT EXISTS ix_orders_manager_msg ON orders(manager_chat_id, manager_message_id);
CREATE INDEX IF NOT EXISTS ix_referral_attributions_referrer ON referral_attributions(referrer_id);
CREATE INDEX IF NOT EXISTS ix_referral_ledger_referrer_status ON referral_ledger(referrer_id, status);
CREATE INDEX IF NOT EXISTS ix_referral_payouts_referrer ON referral_payouts(referrer_id);
CREATE INDEX IF NOT EXISTS idx_email_changes_sub_time ON profile_email_changes(sub_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_email_changes_prof_time ON profile_email_changes(profile_id, changed_at);
CREATE INDEX IF NOT EXISTS idx_email_changes_ip_time ON profile_email_changes(client_ip, changed_at);
CREATE INDEX IF NOT EXISTS ix_magic_links_email_expires ON magic_links(email, expires_at);
CREATE INDEX IF NOT EXISTS ix_magic_links_created_ip ON magic_links(created_at, request_ip);
CREATE INDEX IF NOT EXISTS ix_magic_links_expires ON magic_links(expires_at);
CREATE INDEX IF NOT EXISTS ix_admin_actions_lookup ON admin_actions(action_type, target_type, target_public_id, created_at DESC);
"""

SCHEMA_VERSION = 3

AWG_TIER_QUOTAS_GB: dict[int, int] = {
    3: 250,
    6: 500,
    9: 1000,
}
AWG_TIER_QUOTAS_BYTES: dict[int, int] = {
    devices: gb * 1024 * 1024 * 1024
    for devices, gb in AWG_TIER_QUOTAS_GB.items()
}


def default_awg_quota_bytes_for_devices(device_limit: int) -> int:
    if device_limit <= 3:
        return AWG_TIER_QUOTAS_BYTES[3]
    if device_limit <= 6:
        return AWG_TIER_QUOTAS_BYTES[6]
    return AWG_TIER_QUOTAS_BYTES[9]

# Order finite-state machine. Any transition not listed here is rejected at the
# storage layer, regardless of what the caller asks for.
ORDER_TRANSITIONS: dict[str, frozenset[str]] = {
    "waiting_payment": frozenset({"provisioning", "auto_provision", "pending_provision", "cancelled", "expired"}),
    "auto_provision": frozenset({"provisioning", "pending_provision", "failed", "cancelled"}),
    "provisioning": frozenset({"delivered", "failed", "waiting_payment", "pending_provision"}),
    "pending_provision": frozenset({"provisioning", "delivered", "failed", "cancelled"}),
    "failed": frozenset({"provisioning", "delivered", "cancelled"}),
    # terminal states (delivered can transition to cancelled upon refund/chargeback; cancelled can transition to provisioning upon admin reactivation)
    "delivered": frozenset({"cancelled"}),
    "cancelled": frozenset({"provisioning"}),
    "expired": frozenset(),
}
TERMINAL_ORDER_STATES = frozenset({"delivered", "cancelled", "expired"})


class OrderStateError(RuntimeError):
    """Raised when an order transition violates the FSM or a precondition."""


class DatabaseQueryError(RuntimeError):
    """Raised when a database query execution or connection fails."""


class Store:
    def __init__(self, database_path: Path, replica_name: str | None = None, settings: Any = None):
        self.database_path = Path(database_path)
        self.settings = settings
        self._turso_url = (
            os.environ.get("TURSO_DATABASE_URL", "").strip().strip('"\'')
            or os.environ.get("LIBSQL_URL", "").strip().strip('"\'')
        )
        self._turso_token = (
            os.environ.get("TURSO_AUTH_TOKEN", "").strip().strip('"\'')
            or os.environ.get("LIBSQL_AUTH_TOKEN", "").strip().strip('"\'')
        )
        replica_enabled = os.environ.get("TURSO_REPLICA_ENABLED", "true").strip().strip('"\'').lower() in ("1", "true", "yes")
        self._replica_mgr: LibsqlReplicaManager | None = None
        self._miss_sync_at: OrderedDict[str, float] = OrderedDict()
        self._miss_sync_lock = threading.Lock()
        if replica_enabled and self._turso_url and self._turso_token and HAS_LIBSQL and LibsqlReplicaManager is not None:
            r_name = (replica_name or os.environ.get("TURSO_REPLICA_NAME", "")).strip()
            if not r_name:
                import sys
                main_cmd = " ".join(sys.argv).lower()
                if "subjson" in main_cmd or "app.py" in main_cmd:
                    r_name = "subjson"
                elif "bot" in main_cmd:
                    r_name = "bot"
                elif "web" in main_cmd:
                    r_name = "web"
                else:
                    r_name = "shared"
            replica_path = self.database_path.parent / f"{self.database_path.stem}_replica_{r_name}{self.database_path.suffix}"
            self._replica_mgr = LibsqlReplicaManager(
                local_replica_path=str(replica_path),
                sync_url=self._turso_url,
                auth_token=self._turso_token,
                auto_sync_interval=float(os.environ.get("TURSO_SYNC_INTERVAL", "300.0")),
            )

    def init(self) -> None:
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        if self._replica_mgr is not None:
            self._replica_mgr.force_sync()
            with self._connect() as conn:
                existing_tables = {
                    str(row["name"])
                    for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
                }
                if "orders" not in existing_tables:
                    conn.executescript(SCHEMA)
                else:
                    try:
                        conn.execute("DROP INDEX IF EXISTS uq_open_orders_promo;")
                        conn.execute("CREATE INDEX IF NOT EXISTS ix_open_orders_promo ON orders(promo_id, status) WHERE promo_id IS NOT NULL;")
                        conn.executescript(IDEMPOTENT_SCHEMA_ENSURE)
                    except Exception:
                        pass
            return
        init_conn = self._open()
        try:
            init_conn.execute("PRAGMA journal_mode = WAL;")
        finally:
            init_conn.close()
        with self._connect() as conn:
            existing_tables = {
                str(row["name"])
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            }
            if "orders" in existing_tables:
                self._ensure_column(conn, "orders", "customer_email", "TEXT NOT NULL DEFAULT ''")
                self._ensure_column(conn, "orders", "web_token_hash", "TEXT")
                self._ensure_column(conn, "orders", "version", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(conn, "orders", "external_id", "TEXT")
            if "profiles" in existing_tables:
                self._ensure_column(conn, "profiles", "awg_quota_bytes", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(conn, "profiles", "awg_used_bytes", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(conn, "profiles", "awg_reset_at", "INTEGER")
                self._ensure_column(conn, "profiles", "device_limit", "INTEGER NOT NULL DEFAULT 3")
                self._ensure_column(conn, "profiles", "xui_sub_id", "TEXT")
                self._ensure_column(conn, "profiles", "xui_traffic_baseline", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(conn, "profiles", "xui_reset_at", "INTEGER")
            if "awg_slots" in existing_tables:
                self._ensure_column(conn, "awg_slots", "server_code", "TEXT NOT NULL DEFAULT 'nl'")
                table_sql_row = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='awg_slots'").fetchone()
                table_sql = str(table_sql_row["sql"] or "") if table_sql_row else ""
                if "UNIQUE(profile_public_id, slot_index)" in table_sql:
                    # Migrate awg_slots table to UNIQUE(profile_public_id, slot_index, server_code)
                    conn.execute("ALTER TABLE awg_slots RENAME TO awg_slots_migration_old;")
                    conn.execute("""
                    CREATE TABLE awg_slots (
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      profile_public_id TEXT NOT NULL,
                      slot_index INTEGER NOT NULL,
                      slot_label TEXT NOT NULL,
                      public_key TEXT NOT NULL UNIQUE,
                      private_key_enc TEXT NOT NULL,
                      preshared_key TEXT,
                      client_ip TEXT NOT NULL,
                      enabled INTEGER NOT NULL DEFAULT 1,
                      created_at INTEGER NOT NULL,
                      updated_at INTEGER NOT NULL,
                      server_code TEXT NOT NULL DEFAULT 'nl',
                      FOREIGN KEY (profile_public_id) REFERENCES profiles(public_id),
                      UNIQUE(profile_public_id, slot_index, server_code)
                    );
                    """)
                    conn.execute("""
                    INSERT INTO awg_slots(id, profile_public_id, slot_index, slot_label, public_key, private_key_enc, preshared_key, client_ip, enabled, created_at, updated_at, server_code)
                    SELECT id, profile_public_id, slot_index, slot_label, public_key, private_key_enc, preshared_key, client_ip, enabled, created_at, updated_at, COALESCE(server_code, 'nl')
                    FROM awg_slots_migration_old;
                    """)
                    conn.execute("DROP TABLE awg_slots_migration_old;")
                    conn.execute("CREATE INDEX IF NOT EXISTS ix_awg_slots_profile ON awg_slots(profile_public_id);")
                    conn.execute("CREATE INDEX IF NOT EXISTS ix_awg_slots_public_key ON awg_slots(public_key);")
                    conn.execute("CREATE INDEX IF NOT EXISTS ix_awg_slots_client_ip ON awg_slots(client_ip);")
                    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_awg_slots_server_ip ON awg_slots(server_code, client_ip);")
            conn.executescript(SCHEMA)
            self._ensure_column(conn, "promo_codes", "promo_type", "TEXT NOT NULL DEFAULT 'fixed'")
            self._ensure_column(conn, "promo_codes", "device_limit", "INTEGER NOT NULL DEFAULT 3")
            self._ensure_column(conn, "promo_codes", "duration_months", "INTEGER")
            self._ensure_column(conn, "promo_codes", "fixed_price_rub", "INTEGER")
            self._ensure_column(conn, "orders", "customer_email", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "orders", "web_token_hash", "TEXT")
            self._ensure_column(conn, "orders", "version", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "orders", "external_id", "TEXT")
            self._ensure_column(conn, "webhook_events", "status", "TEXT NOT NULL DEFAULT 'processed'")
            self._ensure_column(conn, "webhook_events", "payload_sha256", "TEXT")
            self._ensure_column(conn, "webhook_events", "attempts", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column(conn, "webhook_events", "last_error", "TEXT")
            self._ensure_column(conn, "webhook_events", "updated_at", "INTEGER")
            self._ensure_column(conn, "profiles", "awg_quota_bytes", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "profiles", "awg_used_bytes", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "profiles", "awg_reset_at", "INTEGER")
            self._ensure_column(conn, "profiles", "device_limit", "INTEGER NOT NULL DEFAULT 3")
            self._ensure_column(conn, "profiles", "xui_sub_id", "TEXT")
            self._ensure_column(conn, "profiles", "xui_traffic_baseline", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "profiles", "xui_reset_at", "INTEGER")
            self._ensure_column(conn, "awg_slots", "server_code", "TEXT NOT NULL DEFAULT 'nl'")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_awg_slots_server_ip ON awg_slots(server_code, client_ip);")
            conn.execute("CREATE INDEX IF NOT EXISTS ix_orders_provisioned_profile ON orders(provisioned_profile_id);")
            conn.execute("DROP INDEX IF EXISTS idx_orders_external_id;")
            conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_orders_external_id ON orders(external_id) WHERE external_id IS NOT NULL;")
            conn.execute("DROP INDEX IF EXISTS uq_open_orders_promo;")
            conn.execute("CREATE INDEX IF NOT EXISTS ix_open_orders_promo ON orders(promo_id, status) WHERE promo_id IS NOT NULL;")
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(?, ?)",
                (SCHEMA_VERSION, now_ts()),
            )

    @staticmethod
    def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
        columns = {
            str(row["name"])
            for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if column not in columns:
            try:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            except sqlite3.OperationalError as exc:
                if "duplicate column name" not in str(exc).lower():
                    raise

    def _open(self) -> sqlite3.Connection | Any:
        if self._replica_mgr is not None:
            return self._replica_mgr.connect()
        # Ensure parent directory exists before sqlite3.connect
        Path(self.database_path).parent.mkdir(parents=True, exist_ok=True)
        # isolation_level=None => Python does not inject implicit BEGINs; we
        # control transaction boundaries explicitly (autocommit otherwise).
        conn = sqlite3.connect(self.database_path, timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        return conn

    def connect(self) -> sqlite3.Connection | Any:
        """Return a live, thread-safe connection (LibsqlConnectionProxy or sqlite3.Connection)."""
        return self._open()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection | Any]:
        """Context manager yielding an auto-closing database connection."""
        conn = self._open()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def read_connection(self) -> Iterator[sqlite3.Connection | Any]:
        """Fast thread-safe read-only connection to local replica without transaction overhead."""
        if self._replica_mgr is not None:
            if hasattr(self._replica_mgr, "ro_connection"):
                with self._replica_mgr.ro_connection() as ro_conn:
                    if ro_conn is not None:
                        yield ro_conn
                        return
            else:
                ro_conn = self._replica_mgr._get_ro_conn()
                if ro_conn is not None:
                    yield ro_conn
                    return
        conn = self._open()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Legacy helper: a DEFERRED transaction around the block.

        Prefer :meth:`transaction` (BEGIN IMMEDIATE) for any read-modify-write.
        """
        conn = self._open()
        try:
            conn.execute("BEGIN;")
            yield conn
            if conn.in_transaction:  # executescript() may have auto-committed
                conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialising write transaction (BEGIN IMMEDIATE).

        Acquires the RESERVED lock up-front so concurrent writers queue on
        ``busy_timeout`` instead of failing with SQLITE_BUSY mid-transaction,
        and so SELECT-then-UPDATE sequences are free of TOCTOU races.
        """
        conn = self._open()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def online_backup(self, destination: Path | str, *, pages: int = 256) -> Path:
        """Consistent snapshot using the SQLite online-backup API (safe under WAL)."""
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if self._replica_mgr is not None:
            import shutil
            self._replica_mgr.force_sync()
            shutil.copy2(self._replica_mgr._path, destination)
            return destination
        tmp = destination.with_suffix(destination.suffix + ".tmp")
        src = self._open()
        try:
            dst = sqlite3.connect(tmp)
            try:
                src.backup(dst, pages=pages)
                dst.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally:
                dst.close()
        finally:
            src.close()
        tmp.replace(destination)
        return destination

    # ------------------------------------------------------------------
    # Order finite-state machine
    # ------------------------------------------------------------------
    @staticmethod
    def _log_transition(
        conn: sqlite3.Connection,
        order_public_id: str,
        from_status: str | None,
        to_status: str,
        actor: str,
        reason: str | None,
    ) -> None:
        conn.execute(
            """
            INSERT INTO order_state_log(order_public_id, from_status, to_status, actor, reason, created_at)
            VALUES(?, ?, ?, ?, ?, ?)
            """,
            (order_public_id, from_status, to_status, actor, reason, now_ts()),
        )

    def transition_order(
        self,
        public_id_value: str,
        to_status: str,
        *,
        expected_from: Iterable[str] | None = None,
        actor: str = "system",
        reason: str | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> dict[str, Any]:
        """Atomically move an order along the FSM.

        ``UPDATE ... WHERE status IN (allowed)`` is the compare-and-swap that
        makes concurrent confirm/cancel/expire requests safe: exactly one wins.
        Raises :class:`OrderStateError` on any illegal transition.
        """
        if to_status not in ORDER_TRANSITIONS:
            raise OrderStateError(f"Unknown order status {to_status!r}")
        allowed_from = {s for s, targets in ORDER_TRANSITIONS.items() if to_status in targets}
        if expected_from is not None:
            allowed_from &= set(expected_from)
        if not allowed_from:
            raise OrderStateError(f"No legal transition into {to_status!r}")

        def _run(c: sqlite3.Connection) -> dict[str, Any]:
            current = c.execute(
                "SELECT status, external_id FROM orders WHERE public_id = ?", (public_id_value,)
            ).fetchone()
            if current is None:
                raise OrderStateError(f"Order {public_id_value} not found")
            from_status = str(current["status"])
            if from_status == "delivered" and to_status == "cancelled":
                ext = str(current["external_id"] or "")
                if not (ext.startswith("digiseller:") or actor in ("digiseller_webhook", "digiseller_reconciliation", "admin_refund", "refund")):
                    raise OrderStateError(
                        f"Refusing delivered -> cancelled for internal order {public_id_value} (actor={actor})"
                    )
            placeholders = ",".join("?" for _ in allowed_from)
            now = now_ts()
            closed = to_status in TERMINAL_ORDER_STATES
            cur = c.execute(
                f"""
                UPDATE orders
                SET status = ?, updated_at = ?, version = version + 1,
                    closed_at = CASE WHEN ? THEN COALESCE(closed_at, ?) ELSE closed_at END
                WHERE public_id = ? AND status IN ({placeholders})
                """,
                (to_status, now, int(closed), now, public_id_value, *sorted(allowed_from)),
            )
            if cur.rowcount != 1:
                raise OrderStateError(
                    f"Illegal transition for {public_id_value}: {from_status} -> {to_status}"
                )
            self._log_transition(c, public_id_value, from_status, to_status, actor, reason)
            row = c.execute("SELECT * FROM orders WHERE public_id = ?", (public_id_value,)).fetchone()
            return self._row_to_dict(row) or {}

        if conn is not None:
            return _run(conn)
        with self.transaction() as c:
            return _run(c)

    def list_order_state_log(self, public_id_value: str) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM order_state_log WHERE order_public_id = ? ORDER BY id",
                (public_id_value,),
            ).fetchall()
        return [self._row_to_dict(r) or {} for r in rows]

    def claim_order_for_provisioning(
        self,
        public_id_value: str,
        *,
        actor: str,
        idempotency_key: str,
        amount_rub: int,
        confirmed_by_id: str | None = None,
        method: str = "manual_sbp",
        reference: str | None = None,
    ) -> dict[str, Any]:
        """Phase 1 of manual payment confirmation (single BEGIN IMMEDIATE).

        In one transaction: CAS order waiting_payment->provisioning, consume
        promo / invite (if any) and write a ``payment_confirmations`` row with
        status ``claimed``. If anything fails, everything rolls back.
        """
        with self.transaction() as conn:
            order_row = conn.execute("SELECT * FROM orders WHERE public_id = ?", (public_id_value,)).fetchone()
            order = self._row_to_dict(order_row)
            if not order:
                raise OrderStateError(f"Order {public_id_value} not found")
            existing = conn.execute(
                "SELECT * FROM payment_confirmations WHERE order_public_id = ?", (public_id_value,)
            ).fetchone()
            if existing is not None:
                raise OrderStateError(
                    f"Order {public_id_value} already has a payment confirmation "
                    f"(status={existing['status']}, key={existing['idempotency_key']})"
                )
            expected = int(order.get("final_price_rub") or 0)
            if int(amount_rub) < expected:
                raise OrderStateError(
                    f"Amount mismatch for {public_id_value}: paid {amount_rub} < expected {expected}"
                )
            self.transition_order(
                public_id_value,
                "provisioning",
                expected_from=("waiting_payment", "auto_provision", "failed"),
                actor=actor,
                reason="payment_confirmed",
                conn=conn,
            )
            now = now_ts()
            promo_id = order.get("promo_id")
            if promo_id and order.get("kind") in {"purchase", "renewal"}:
                cur = conn.execute(
                    """
                    UPDATE promo_codes
                    SET used_count = used_count + 1, last_used_at = ?
                    WHERE id = ? AND enabled = 1 AND (max_uses <= 0 OR used_count < max_uses)
                      AND (expires_at IS NULL OR expires_at > ?)
                    """,
                    (now, int(promo_id), now),
                )
                if cur.rowcount != 1:
                    raise OrderStateError(f"Promo code for order {public_id_value} is exhausted or disabled")
            invite_id = order.get("invite_id")
            if invite_id and not (order.get("meta_json") or {}).get("invite_consumed"):
                cur = conn.execute(
                    """
                    UPDATE invite_tokens
                    SET used_count = used_count + 1
                    WHERE id = ? AND enabled = 1 AND used_count < max_uses
                      AND (expires_at IS NULL OR expires_at > ?)
                    """,
                    (int(invite_id), now),
                )
                if cur.rowcount != 1:
                    raise OrderStateError(f"Invite for order {public_id_value} is exhausted or disabled")
            conn.execute(
                """
                INSERT INTO payment_confirmations(
                  order_public_id, idempotency_key, confirmed_by, confirmed_by_id, amount_rub,
                  expected_amount_rub, method, reference, status, created_at, meta_json
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'claimed', ?, '{}')
                """,
                (
                    public_id_value,
                    idempotency_key,
                    actor,
                    str(confirmed_by_id) if confirmed_by_id is not None else None,
                    int(amount_rub),
                    expected,
                    method,
                    reference,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM orders WHERE public_id = ?", (public_id_value,)).fetchone()
            return self._row_to_dict(row) or {}

    def finalize_order_delivered(
        self,
        public_id_value: str,
        *,
        profile_public_id: str | None,
        actor: str,
        meta_update: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Phase 3: provisioning succeeded – mark delivered + close confirmation."""
        with self.transaction() as conn:
            if profile_public_id:
                profile_row = conn.execute(
                    "SELECT id FROM profiles WHERE public_id = ?", (profile_public_id,)
                ).fetchone()
                if profile_row is None:
                    raise KeyError(profile_public_id)
                conn.execute(
                    "UPDATE orders SET provisioned_profile_id = ? WHERE public_id = ?",
                    (profile_row["id"], public_id_value),
                )
            if meta_update:
                current = conn.execute(
                    "SELECT meta_json FROM orders WHERE public_id = ?", (public_id_value,)
                ).fetchone()
                meta = {}
                if current and current["meta_json"]:
                    try:
                        meta = json.loads(current["meta_json"])
                    except json.JSONDecodeError:
                        meta = {}
                meta.update(meta_update)
                conn.execute(
                    "UPDATE orders SET meta_json = ? WHERE public_id = ?",
                    (json.dumps(meta, ensure_ascii=False, separators=(",", ":")), public_id_value),
                )
            order = self.transition_order(
                public_id_value,
                "delivered",
                expected_from=("provisioning", "auto_provision"),
                actor=actor,
                reason="provisioned",
                conn=conn,
            )
            conn.execute(
                """
                UPDATE payment_confirmations
                SET status = 'finalized', finalized_at = ?
                WHERE order_public_id = ? AND status = 'claimed'
                """,
                (now_ts(), public_id_value),
            )
            return order

    def fail_order_provisioning(
        self,
        public_id_value: str,
        *,
        actor: str,
        error: str,
        release_reservations: bool = True,
    ) -> dict[str, Any]:
        """Compensation path: provisioning failed after the claim.

        Moves the order to ``failed`` (admin can retry) and, when requested,
        returns the promo/invite usage and removes the claimed confirmation so
        that a later confirm starts from a clean slate. All in one transaction.
        """
        with self.transaction() as conn:
            order_row = conn.execute("SELECT * FROM orders WHERE public_id = ?", (public_id_value,)).fetchone()
            order = self._row_to_dict(order_row) or {}
            result = self.transition_order(
                public_id_value,
                "failed",
                expected_from=("provisioning", "auto_provision"),
                actor=actor,
                reason=error[:500],
                conn=conn,
            )
            if release_reservations:
                if order.get("promo_id"):
                    conn.execute(
                        "UPDATE promo_codes SET used_count = MAX(0, used_count - 1) WHERE id = ?",
                        (int(order["promo_id"]),),
                    )
                if order.get("invite_id") and not (order.get("meta_json") or {}).get("invite_consumed"):
                    conn.execute(
                        "UPDATE invite_tokens SET used_count = MAX(0, used_count - 1) WHERE id = ?",
                        (int(order["invite_id"]),),
                    )
                conn.execute(
                    "DELETE FROM payment_confirmations WHERE order_public_id = ? AND status = 'claimed'",
                    (public_id_value,),
                )
            else:
                conn.execute(
                    "UPDATE payment_confirmations SET status = 'failed', error = ? WHERE order_public_id = ?",
                    (error[:1000], public_id_value),
                )
            return result

    def get_payment_confirmation(self, public_id_value: str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM payment_confirmations WHERE order_public_id = ?", (public_id_value,)
            ).fetchone()
        return self._row_to_dict(row)

    def list_stale_provisioning_orders(self, older_than_seconds: int = 600) -> list[dict[str, Any]]:
        """Orders stuck in ``provisioning`` (process crashed mid-flight)."""
        cutoff = now_ts() - int(older_than_seconds)
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM orders WHERE status = 'provisioning' AND updated_at < ? ORDER BY updated_at",
                (cutoff,),
            ).fetchall()
        return [self._row_to_dict(r) or {} for r in rows]

    # ------------------------------------------------------------------
    # Web order tokens (hashed at rest) & magic links
    # ------------------------------------------------------------------
    def set_order_web_token(self, public_id_value: str, token: str) -> None:
        from .security import hash_token

        with self.transaction() as conn:
            conn.execute(
                "UPDATE orders SET web_token_hash = ?, updated_at = ? WHERE public_id = ?",
                (hash_token(token, purpose="order_web"), now_ts(), public_id_value),
            )

    def get_order_by_web_token(self, public_id_value: str, token: str) -> dict[str, Any] | None:
        order = self.get_order(public_id_value)
        if not order:
            return None
        stored = str(order.get("web_token_hash") or "")
        if stored and any(constant_time_equals(stored, cand) for cand in hash_token_candidates(token, purpose="order_web")):
            return order

        meta = order.get("meta_json") or {}
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except Exception:
                meta = {}

        # Check deterministic token from subscription cabinet across all canonical sub_id candidates
        sub_candidates: list[str] = []
        for raw_cand in (
            meta.get("target_sub_id"),
            meta.get("sub_id"),
            meta.get("xui_sub_id"),
            meta.get("xui_client_id"),
            meta.get("profile_public_id"),
            meta.get("renewal_profile_public_id"),
            order.get("public_id"),
        ):
            val = str(raw_cand or "").strip()
            if val and val not in sub_candidates:
                sub_candidates.append(val)
        prof = self.get_profile_for_order(public_id_value)
        if prof:
            for raw_cand in (
                prof.get("xui_sub_id"),
                prof.get("xui_client_id"),
                prof.get("public_id"),
            ):
                val = str(raw_cand or "").strip()
                if val and val not in sub_candidates:
                    sub_candidates.append(val)
        for sub_cand in sub_candidates:
            if any(constant_time_equals(cand, token) for cand in derive_sub_order_token_candidates(public_id_value, sub_cand)):
                return order

        if not stored:
            # Legacy orders created before v2 kept the token in meta_json.
            legacy = str(meta.get("web_token") or "")
            if legacy and constant_time_equals(legacy, token):
                return order
        return None

    def create_magic_link(self, *, email: str, token: str, ttl_seconds: int, request_ip: str | None) -> None:
        from .security import hash_token

        now = now_ts()
        clean_email = email.strip().lower()
        with self.transaction() as conn:
            conn.execute(
                """
                INSERT INTO magic_links(token_hash, email, created_at, expires_at, used_at, request_ip)
                VALUES(?, ?, ?, ?, NULL, ?)
                """,
                (hash_token(token, purpose="magic_link"), clean_email, now, now + int(ttl_seconds), request_ip),
            )
            # Keep a bounded active set (latest 3 active links) so unauthenticated requests cannot DoS active sessions
            conn.execute(
                """
                UPDATE magic_links
                SET expires_at = ?
                WHERE email = ? AND expires_at > ?
                  AND token_hash NOT IN (
                      SELECT token_hash FROM magic_links
                      WHERE email = ? AND expires_at > ?
                      ORDER BY created_at DESC, rowid DESC
                      LIMIT 3
                  )
                """,
                (now - 1, clean_email, now, clean_email, now),
            )
            # Housekeeping: drop expired links older than a day.
            conn.execute("DELETE FROM magic_links WHERE expires_at < ?", (now - 86400,))

    def _should_miss_sync(self, key: str, cooldown: float = 60.0) -> bool:
        """Bounded LRU+TTL cooldown for miss-triggered replica syncs (global cadence guarded by force_sync)."""
        now_m = time.monotonic()
        with self._miss_sync_lock:
            last_sync = self._miss_sync_at.get(key)
            if last_sync is not None and (now_m - last_sync < cooldown):
                return False
            if key in self._miss_sync_at:
                self._miss_sync_at.move_to_end(key)
            elif len(self._miss_sync_at) >= _MISS_SYNC_MAX_ENTRIES:
                while self._miss_sync_at:
                    _, oldest_ts = next(iter(self._miss_sync_at.items()))
                    if now_m - oldest_ts < cooldown:
                        break
                    self._miss_sync_at.popitem(last=False)
                while len(self._miss_sync_at) >= _MISS_SYNC_MAX_ENTRIES:
                    self._miss_sync_at.popitem(last=False)
            self._miss_sync_at[key] = now_m
            return True

    def consume_magic_link(self, token: str, *, single_use: bool = False, authoritative: bool = False) -> str | None:
        """
        Validates magic link.
        If single_use is True, burns the link immediately (single-use).
        If single_use is False (default), allows multiple visits within the active TTL window
        (recording used_at on first visit for audit/logging), expiring only after expires_at.
        When authoritative is True (after external HMAC verification), replica lag or sync
        cooldowns fall through to the primary write transaction instead of rejecting valid links.
        """
        now = now_ts()
        tok_cands = hash_token_candidates(token, purpose="magic_link")
        tok_placeholders = ", ".join("?" for _ in tok_cands)

        # Fast path & DoW protection: verify existence via RO connection first (<1ms)
        with self.read_connection() as rconn:
            ro_row = rconn.execute(
                f"SELECT email, used_at, expires_at FROM magic_links WHERE token_hash IN ({tok_placeholders}) AND expires_at >= ? LIMIT 1",
                (*tok_cands, now),
            ).fetchone()
        if not ro_row and self._replica_mgr is not None:
            try:
                self._replica_mgr.force_sync(min_interval=0.0 if authoritative else 5.0)
                with self.read_connection() as rconn:
                    ro_row = rconn.execute(
                        f"SELECT email, used_at, expires_at FROM magic_links WHERE token_hash IN ({tok_placeholders}) AND expires_at >= ? LIMIT 1",
                        (*tok_cands, now),
                    ).fetchone()
            except Exception:
                pass
        if not ro_row and not authoritative:
            return None
        if ro_row:
            if single_use and ro_row["used_at"] is not None:
                return None
            if not single_use and ro_row["used_at"] is not None:
                return str(ro_row["email"])

        with self.transaction() as conn:
            if single_use:
                cur = conn.execute(
                    f"""
                    UPDATE magic_links SET used_at = ?
                    WHERE token_hash IN ({tok_placeholders}) AND used_at IS NULL AND expires_at >= ?
                    RETURNING email
                    """,
                    (now, *tok_cands, now),
                )
            else:
                cur = conn.execute(
                    f"""
                    UPDATE magic_links SET used_at = coalesce(used_at, ?)
                    WHERE token_hash IN ({tok_placeholders}) AND expires_at >= ?
                    RETURNING email
                    """,
                    (now, *tok_cands, now),
                )
            row = cur.fetchone()
        return str(row["email"]) if row else None

    def count_recent_magic_links(self, *, email: str, request_ip: str | None, window_seconds: int) -> int:
        since = now_ts() - int(window_seconds)
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS n FROM magic_links
                WHERE created_at >= ? AND (email = ? OR (request_ip IS NOT NULL AND request_ip = ?))
                """,
                (since, email.lower(), request_ip),
            ).fetchone()
        return int(row["n"] if row else 0)

    @staticmethod
    def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        result = dict(row)
        for key in ("context_json", "meta_json"):
            if key in result and isinstance(result[key], str):
                try:
                    result[key] = json.loads(result[key])
                except Exception:
                    pass
        if "private_key_enc" in result and isinstance(result["private_key_enc"], str):
            from .security import decrypt_wg_secret
            result["private_key_enc"] = decrypt_wg_secret(result["private_key_enc"])
        if "preshared_key" in result and isinstance(result["preshared_key"], str):
            from .security import decrypt_wg_secret
            result["preshared_key"] = decrypt_wg_secret(result["preshared_key"])
        return result

    def get_session(self, chat_id: int | str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT chat_id, scope, state, context_json, updated_at FROM chat_sessions WHERE chat_id = ?",
                (str(chat_id),),
            ).fetchone()
        return self._row_to_dict(row)

    def set_session(self, chat_id: int | str, scope: str, state: str, context: dict[str, Any]) -> None:
        payload = json.dumps(context, ensure_ascii=False, separators=(",", ":"))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO chat_sessions(chat_id, scope, state, context_json, updated_at)
                VALUES(?, ?, ?, ?, ?)
                ON CONFLICT(chat_id) DO UPDATE SET
                  scope = excluded.scope,
                  state = excluded.state,
                  context_json = excluded.context_json,
                  updated_at = excluded.updated_at
                """,
                (str(chat_id), scope, state, payload, now_ts()),
            )

    def clear_session(self, chat_id: int | str) -> None:
        with self.transaction() as conn:
            conn.execute("DELETE FROM chat_sessions WHERE chat_id = ?", (str(chat_id),))

    def upsert_telegram_user(self, *, user: dict[str, Any], chat_id: int | str) -> None:
        user_id = str(user.get("id") or "")
        if not user_id:
            return
        now = now_ts()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO telegram_users(
                  user_id, chat_id, username, first_name, last_name, is_bot,
                  first_seen_at, last_seen_at
                )
                VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                  chat_id = excluded.chat_id,
                  username = excluded.username,
                  first_name = excluded.first_name,
                  last_name = excluded.last_name,
                  is_bot = excluded.is_bot,
                  last_seen_at = excluded.last_seen_at
                """,
                (
                    user_id,
                    str(chat_id),
                    (user.get("username") or "").strip() or None,
                    (user.get("first_name") or "").strip() or None,
                    (user.get("last_name") or "").strip() or None,
                    int(bool(user.get("is_bot"))),
                    now,
                    now,
                ),
            )

    def list_chat_ids_by_scope(self, scope: str) -> list[str]:
        if scope == "admin":
            # Strictly return ONLY configured admin TG IDs
            admin_ids: list[str] = []
            if getattr(self, "settings", None) and getattr(self.settings, "admin_user_ids", None):
                admin_ids = [str(uid).strip() for uid in self.settings.admin_user_ids if str(uid).strip()]
            if not admin_ids:
                raw_env = os.environ.get("ADMIN_TG_IDS", "").strip()
                if raw_env:
                    admin_ids = [s.strip().strip('"\'') for s in raw_env.split(",") if s.strip().strip('"\'')]
            # Deduplicate while preserving order
            seen = set()
            result = []
            for aid in admin_ids:
                if aid and aid not in seen:
                    seen.add(aid)
                    result.append(aid)
            return result

        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT chat_id FROM chat_sessions WHERE scope = ? ORDER BY updated_at DESC",
                (scope,),
            ).fetchall()
            return [str(row["chat_id"]) for row in rows if row["chat_id"]]

    def create_invite(self, max_uses: int = 1, expires_at: int | None = None, note: str = "") -> tuple[str, dict[str, Any]]:
        code = random_code("INV")
        now = now_ts()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO invite_tokens(code_hash, code_preview, max_uses, expires_at, created_at, note)
                VALUES(?, ?, ?, ?, ?, ?)
                """,
                (hash_secret(code), masked_code(code), max_uses, expires_at, now, note.strip() or None),
            )
            invite_id = cursor.lastrowid
            row = conn.execute("SELECT * FROM invite_tokens WHERE id = ?", (invite_id,)).fetchone()
        return code, dict(row)

    def find_valid_invite(self, code: str) -> dict[str, Any] | None:
        now = now_ts()
        cands = hash_secret_candidates(code)
        placeholders = ", ".join("?" for _ in cands)
        with self.read_connection() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM invite_tokens
                WHERE code_hash IN ({placeholders})
                  AND enabled = 1
                  AND used_count < max_uses
                  AND (expires_at IS NULL OR expires_at > ?)
                LIMIT 1
                """,
                (*cands, now),
            ).fetchone()
        return self._row_to_dict(row)

    def consume_invite(self, code_or_id: str | int) -> dict[str, Any] | None:
        now = now_ts()
        with self._connect() as conn:
            if isinstance(code_or_id, int) or (isinstance(code_or_id, str) and code_or_id.isdigit()):
                cursor = conn.execute(
                    """
                    UPDATE invite_tokens
                    SET used_count = used_count + 1
                    WHERE id = ?
                      AND enabled = 1
                      AND used_count < max_uses
                      AND (expires_at IS NULL OR expires_at > ?)
                    RETURNING *
                    """,
                    (int(code_or_id), now),
                )
            else:
                cands = hash_secret_candidates(str(code_or_id))
                placeholders = ", ".join("?" for _ in cands)
                cursor = conn.execute(
                    f"""
                    UPDATE invite_tokens
                    SET used_count = used_count + 1
                    WHERE code_hash IN ({placeholders})
                      AND enabled = 1
                      AND used_count < max_uses
                      AND (expires_at IS NULL OR expires_at > ?)
                    RETURNING *
                    """,
                    (*cands, now),
                )
            row = cursor.fetchone()
            return self._row_to_dict(row)

    def mark_invite_used(self, invite_id: int) -> dict[str, Any] | None:
        return self.consume_invite(invite_id)

    def restore_invite(self, invite_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE invite_tokens
                SET used_count = MAX(0, used_count - 1)
                WHERE id = ?
                RETURNING *
                """,
                (int(invite_id),),
            )
            row = cursor.fetchone()
            return self._row_to_dict(row)

    def create_promo_code(
        self,
        *,
        promo_type: str = "fixed",
        transport: str,
        duration_days: int,
        discount_percent: int,
        duration_months: int | None = None,
        fixed_price_rub: int | None = None,
        device_limit: int = 3,
        profile_mode: str,
        family_label: str | None = None,
        max_uses: int = 1,
        expires_at: int | None = None,
    ) -> tuple[str, dict[str, Any]]:
        code = random_code("PROMO")
        now = now_ts()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO promo_codes(
                  code_hash, code_preview, promo_type, transport, duration_days,
                  duration_months, discount_percent, fixed_price_rub,
                  device_limit, profile_mode, family_label,
                  max_uses, expires_at, created_at
                )
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hash_secret(code),
                    masked_code(code),
                    promo_type,
                    transport,
                    duration_days,
                    duration_months,
                    discount_percent,
                    fixed_price_rub,
                    int(device_limit),
                    profile_mode,
                    family_label,
                    max_uses,
                    expires_at,
                    now,
                ),
            )
            promo_id = cursor.lastrowid
            row = conn.execute("SELECT * FROM promo_codes WHERE id = ?", (promo_id,)).fetchone()
        return code, dict(row)

    def get_promo_code(self, promo_id: int) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM promo_codes WHERE id = ?", (int(promo_id),)).fetchone()
        return self._row_to_dict(row)

    @staticmethod
    def is_promo_valid(promo: dict[str, Any] | None) -> bool:
        if not promo:
            return False
        if not int(promo.get("enabled") or 0):
            return False
        if promo.get("expires_at") and int(promo["expires_at"]) < now_ts():
            return False
        max_uses = int(promo.get("max_uses") or 0)
        if max_uses <= 0:
            return True
        return int(promo.get("used_count") or 0) < max_uses

    def get_valid_promo_by_id(self, promo_id: int) -> dict[str, Any] | None:
        now = now_ts()
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT * FROM promo_codes
                WHERE id = ?
                  AND enabled = 1
                  AND (max_uses <= 0 OR used_count < max_uses)
                  AND (expires_at IS NULL OR expires_at > ?)
                """,
                (int(promo_id), now),
            ).fetchone()
        return self._row_to_dict(row)

    def find_valid_promo(self, code: str) -> dict[str, Any] | None:
        now = now_ts()
        cands = hash_secret_candidates(code)
        placeholders = ", ".join("?" for _ in cands)
        with self.read_connection() as conn:
            row = conn.execute(
                f"""
                SELECT * FROM promo_codes
                WHERE code_hash IN ({placeholders})
                  AND enabled = 1
                  AND (max_uses <= 0 OR used_count < max_uses)
                  AND (expires_at IS NULL OR expires_at > ?)
                LIMIT 1
                """,
                (*cands, now),
            ).fetchone()
        return self._row_to_dict(row)

    def get_open_order_for_promo(self, promo_id: int) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            promo_row = conn.execute(
                "SELECT max_uses, used_count FROM promo_codes WHERE id = ?",
                (int(promo_id),),
            ).fetchone()
            if not promo_row:
                return None
            max_uses = int(promo_row["max_uses"] or 0)
            if max_uses <= 0:
                return None
            used_count = int(promo_row["used_count"] or 0)

            open_count_row = conn.execute(
                """
                SELECT COUNT(*) as cnt
                FROM orders
                WHERE promo_id = ?
                  AND closed_at IS NULL
                  AND status IN ('waiting_payment', 'auto_provision')
                """,
                (int(promo_id),),
            ).fetchone()
            open_count = int(open_count_row["cnt"] if open_count_row else 0)

            if open_count + used_count >= max_uses:
                row = conn.execute(
                    """
                    SELECT *
                    FROM orders
                    WHERE promo_id = ?
                      AND closed_at IS NULL
                      AND status IN ('waiting_payment', 'auto_provision')
                    ORDER BY created_at ASC, id ASC
                    LIMIT 1
                    """,
                    (int(promo_id),),
                ).fetchone()
                return self._row_to_dict(row)
            return None

    def consume_promo_code(self, code_or_id: str | int) -> dict[str, Any] | None:
        now = now_ts()
        with self._connect() as conn:
            if isinstance(code_or_id, int) or (isinstance(code_or_id, str) and code_or_id.isdigit()):
                cursor = conn.execute(
                    """
                    UPDATE promo_codes
                    SET used_count = used_count + 1, last_used_at = ?
                    WHERE id = ?
                      AND enabled = 1
                      AND (max_uses <= 0 OR used_count < max_uses)
                      AND (expires_at IS NULL OR expires_at > ?)
                    RETURNING *
                    """,
                    (now, int(code_or_id), now),
                )
            else:
                cands = hash_secret_candidates(str(code_or_id))
                placeholders = ", ".join("?" for _ in cands)
                cursor = conn.execute(
                    f"""
                    UPDATE promo_codes
                    SET used_count = used_count + 1, last_used_at = ?
                    WHERE code_hash IN ({placeholders})
                      AND enabled = 1
                      AND (max_uses <= 0 OR used_count < max_uses)
                      AND (expires_at IS NULL OR expires_at > ?)
                    RETURNING *
                    """,
                    (now, *cands, now),
                )
            row = cursor.fetchone()
            return self._row_to_dict(row)

    def mark_promo_used(self, promo_id: int) -> dict[str, Any] | None:
        return self.consume_promo_code(promo_id)

    def restore_promo_code(self, promo_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE promo_codes
                SET used_count = MAX(0, used_count - 1)
                WHERE id = ?
                RETURNING *
                """,
                (int(promo_id),),
            )
            row = cursor.fetchone()
            return self._row_to_dict(row)

    def create_order(
        self,
        *,
        kind: str,
        status: str,
        transport: str,
        duration_days: int,
        profile_mode: str,
        family_label: str | None,
        base_price_rub: int,
        final_price_rub: int,
        promo_id: int | None,
        invite_id: int | None,
        customer_chat_id: int | str | None,
        privacy_ack: bool,
        loss_policy_ack: bool,
        terms_version: str,
        customer_email: str = "",
        external_id: str | None = None,
        meta: dict[str, Any] | None = None,
        web_token: str | None = None,
    ) -> dict[str, Any]:
        now = now_ts()
        merged_meta = dict(meta or {})
        if customer_email:
            merged_meta["customer_email"] = customer_email
        payload = json.dumps(merged_meta, ensure_ascii=False, separators=(",", ":"))
        ext_clean = str(external_id).strip() if external_id else None
        token_hash: str | None = None
        if web_token:
            from .security import hash_token
            token_hash = hash_token(web_token, purpose="order_web")
        for attempt in range(5):
            public = public_id("ord", size=12)
            try:
                with self._connect() as conn:
                    cursor = conn.execute(
                        """
                        INSERT INTO orders(
                          public_id, kind, status, transport, duration_days, profile_mode, family_label,
                          base_price_rub, final_price_rub, promo_id, invite_id, customer_chat_id,
                          privacy_ack, loss_policy_ack, terms_version, customer_email, created_at, updated_at, meta_json, external_id, web_token_hash
                        )
                        VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            public,
                            kind,
                            status,
                            transport,
                            duration_days,
                            profile_mode,
                            family_label,
                            base_price_rub,
                            final_price_rub,
                            promo_id,
                            invite_id,
                            str(customer_chat_id) if customer_chat_id is not None else None,
                            int(privacy_ack),
                            int(loss_policy_ack),
                            terms_version,
                            customer_email,
                            now,
                            now,
                            payload,
                            ext_clean,
                            token_hash,
                        ),
                    )
                    row = conn.execute("SELECT * FROM orders WHERE id = ?", (cursor.lastrowid,)).fetchone()
                    return self._row_to_dict(row) or {}
            except sqlite3.IntegrityError as err:
                if ext_clean and ("external_id" in str(err).lower() or "uq_orders_external_id" in str(err).lower()):
                    LOGGER.info("Order with external_id %s already exists, returning existing", ext_clean)
                    existing = self.get_order_by_external_id(ext_clean)
                    if existing:
                        return existing
                if "orders.public_id" in str(err) and attempt < 4:
                    continue
                raise
        return {}

    def update_order_meta(self, public_id_value: str, meta: dict[str, Any]) -> None:
        meta = dict(meta)
        # Never persist the plaintext web bearer token (kept in-memory only).
        meta.pop("web_token", None)
        payload = json.dumps(meta, ensure_ascii=False, separators=(",", ":"))
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE orders
                SET meta_json = ?, updated_at = ?
                WHERE public_id = ?
                """,
                (payload, now_ts(), public_id_value),
            )

    def get_order(self, public_id_value: str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM orders WHERE public_id = ?", (public_id_value,)).fetchone()
        if row is None and self._replica_mgr is not None:
            pid = str(public_id_value or "").strip()
            if PUBLIC_ID_RE.match(pid) and self._should_miss_sync(pid, cooldown=60.0):
                self._replica_mgr.force_sync(min_interval=2.0)
                with self.read_connection() as conn:
                    row = conn.execute("SELECT * FROM orders WHERE public_id = ?", (public_id_value,)).fetchone()
        return self._row_to_dict(row)

    def get_order_by_platega_tx_id(self, tx_id: str, _retried: bool = False) -> dict[str, Any] | None:
        if not tx_id:
            return None
        # Сначала ищем по новой колонке external_id (быстрый путь)
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM orders WHERE external_id = ? LIMIT 1",
                (tx_id,),
            ).fetchone()
        if row:
            return self._row_to_dict(row)
        # Fallback: ищем в meta_json (для старых ордеров, созданных до миграции)
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM orders WHERE meta_json LIKE ? ORDER BY id DESC LIMIT 5",
                (f"%{tx_id}%",),
            ).fetchall()
        for row in rows:
            d = self._row_to_dict(row)
            if d:
                meta = d.get("meta_json") or {}
                if str(meta.get("platega_transaction_id") or "") == str(tx_id):
                    return d
        if not _retried and self._replica_mgr is not None:
            self._replica_mgr.force_sync(min_interval=2.0)
            return self.get_order_by_platega_tx_id(tx_id, _retried=True)
        return None

    def get_order_by_digiseller_invoice(self, invoice_id: str, _retried: bool = False) -> dict[str, Any] | None:
        """Find order by Digiseller invoice ID via external_id or meta_json."""
        if not invoice_id:
            return None
        inv_str = str(invoice_id).strip()
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM orders WHERE external_id = ? OR external_id = ? LIMIT 1",
                (f"digiseller:{inv_str}", inv_str),
            ).fetchone()
        if row:
            return self._row_to_dict(row)
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM orders WHERE meta_json LIKE ? ORDER BY id DESC LIMIT 5",
                (f"%{inv_str}%",),
            ).fetchall()
        for r in rows:
            d = self._row_to_dict(r)
            if d:
                meta = d.get("meta_json") or {}
                if str(meta.get("digiseller_invoice_id") or "") == inv_str:
                    return d
        if not _retried and self._replica_mgr is not None:
            self._replica_mgr.force_sync(min_interval=2.0)
            return self.get_order_by_digiseller_invoice(invoice_id, _retried=True)
        return None

    def get_order_by_digiseller_unique_code(self, unique_code: str, _retried: bool = False) -> dict[str, Any] | None:
        """Find order by Digiseller unique_code stored inside meta_json."""
        code = str(unique_code or "").strip()
        if not code:
            return None
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM orders WHERE meta_json LIKE ? ORDER BY id DESC LIMIT 5",
                (f"%{code}%",),
            ).fetchall()
        for r in rows:
            d = self._row_to_dict(r)
            if d:
                meta = d.get("meta_json") or {}
                if str(meta.get("digiseller_unique_code") or "") == code:
                    return d
        if not _retried and self._replica_mgr is not None:
            self._replica_mgr.force_sync(min_interval=2.0)
            return self.get_order_by_digiseller_unique_code(unique_code, _retried=True)
        return None

    def get_order_by_external_id(self, external_id: str, _retried: bool = False) -> dict[str, Any] | None:
        """Find order by exact external_id."""
        if not external_id:
            return None
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM orders WHERE external_id = ? LIMIT 1", (str(external_id).strip(),)).fetchone()
            if row:
                return self._row_to_dict(row)
        if not _retried and self._replica_mgr is not None:
            self._replica_mgr.force_sync(min_interval=2.0)
            return self.get_order_by_external_id(external_id, _retried=True)
        return None

    def list_recent_digiseller_orders(self, limit: int = 50) -> list[dict[str, Any]]:
        """List most recent orders created via Digiseller."""
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM orders WHERE external_id LIKE 'digiseller:%' ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [self._row_to_dict(r) or {} for r in rows]

    def record_refund_tombstone(self, gateway: str, invoice_id: str) -> None:
        """Record a refund tombstone so a delayed sale event cannot provision access."""
        event_id = f"tombstone:refund:{invoice_id}"
        self.record_webhook_event(gateway, event_id, "refund", invoice_id)
        self.finish_webhook_event(gateway, event_id, ok=True)

    def is_refund_tombstoned(self, gateway: str, invoice_id: str) -> bool:
        """Check if an invoice has already been tombstoned as refunded."""
        if not invoice_id:
            return False
        event_id = f"tombstone:refund:{invoice_id}"
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT status FROM webhook_events WHERE gateway = ? AND event_id = ? AND status = 'processed'",
                (gateway, event_id),
            ).fetchone()
            return row is not None

    def update_order_meta_and_external_id(self, public_id_value: str, meta: dict[str, Any], external_id: str | None = None) -> None:
        """Atomically updates order metadata and external_id in a single SQL UPDATE."""
        meta = dict(meta)
        # Never persist the plaintext web bearer token (kept in-memory only).
        meta.pop("web_token", None)
        payload = json.dumps(meta, ensure_ascii=False, separators=(",", ":"))
        now = now_ts()
        with self._connect() as conn:
            if external_id:
                conn.execute(
                    """
                    UPDATE orders
                    SET meta_json = ?, external_id = COALESCE(external_id, ?), updated_at = ?
                    WHERE public_id = ?
                    """,
                    (payload, str(external_id), now, public_id_value),
                )
            else:
                conn.execute(
                    """
                    UPDATE orders
                    SET meta_json = ?, updated_at = ?
                    WHERE public_id = ?
                    """,
                    (payload, now, public_id_value),
                )

    def link_order_external_id(self, public_id_value: str, external_id: str) -> None:
        """Привязывает external_id (Platega tx_id) к ордеру. Idempotent — без ошибок при повторном вызове."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE orders SET external_id = ?, updated_at = ?
                WHERE public_id = ? AND external_id IS NULL
                """,
                (external_id, now_ts(), public_id_value),
            )

    def record_webhook_event(
        self,
        gateway: str,
        event_id: str,
        event_type: str,
        order_public_id: str | None = None,
        *,
        payload_sha256: str | None = None,
    ) -> bool:
        """Idempotent *reservation* of an inbound event (returns False on duplicate).

        v1 committed the event as processed *before* any business logic ran, so
        a crash after INSERT lost the event forever (audit A-03). The row is now
        created with status='pending' and must be closed with
        :meth:`finish_webhook_event`. A duplicate whose previous attempt failed
        is allowed to retry (status != processed) – at-least-once semantics with
        exactly-once side effects guaranteed by the order FSM.
        """
        now = now_ts()
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT status, payload_sha256, updated_at FROM webhook_events WHERE gateway = ? AND event_id = ?",
                (gateway, event_id),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO webhook_events(
                      gateway, event_id, event_type, order_public_id, processed_at,
                      status, payload_sha256, attempts, updated_at
                    ) VALUES(?, ?, ?, ?, ?, 'pending', ?, 1, ?)
                    """,
                    (gateway, event_id, event_type, order_public_id, now, payload_sha256, now),
                )
                return True
            if existing["status"] == "processed":
                return False
            # Concurrency protection: if currently in-flight (< 30s), reject concurrent worker
            if existing["status"] == "pending" and (now - (existing["updated_at"] or 0)) < 30:
                return False

            conn.execute(
                """
                UPDATE webhook_events
                SET status = 'pending', attempts = attempts + 1, updated_at = ?
                WHERE gateway = ? AND event_id = ? AND status != 'processed'
                """,
                (now, gateway, event_id),
            )
            return True

    def finish_webhook_event(self, gateway: str, event_id: str, *, ok: bool, error: str | None = None) -> None:
        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE webhook_events
                SET status = ?, last_error = ?, processed_at = ?, updated_at = ?
                WHERE gateway = ? AND event_id = ?
                """,
                ("processed" if ok else "failed", (error or "")[:1000] or None, now_ts(), now_ts(), gateway, event_id),
            )

    def get_latest_order_for_chat(
        self,
        chat_id: int | str,
        *,
        statuses: tuple[str, ...] | None = None,
    ) -> dict[str, Any] | None:
        query = """
            SELECT *
            FROM orders
            WHERE customer_chat_id = ?
        """
        params: list[Any] = [str(chat_id)]
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            query += f" AND status IN ({placeholders})"
            params.extend(statuses)
        query += " ORDER BY created_at DESC, id DESC LIMIT 1"
        with self.read_connection() as conn:
            row = conn.execute(query, params).fetchone()
        return self._row_to_dict(row)

    def get_active_order_for_chat(
        self,
        chat_id: int | str,
        *,
        statuses: tuple[str, ...] = ("waiting_payment", "auto_provision"),
    ) -> dict[str, Any] | None:
        query = """
            SELECT *
            FROM orders
            WHERE customer_chat_id = ? AND closed_at IS NULL
        """
        params: list[Any] = [str(chat_id)]
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            query += f" AND status IN ({placeholders})"
            params.extend(statuses)
        query += " ORDER BY created_at DESC, id DESC LIMIT 1"
        with self.read_connection() as conn:
            row = conn.execute(query, params).fetchone()
        return self._row_to_dict(row)

    def list_open_orders_for_chat(
        self,
        chat_id: int | str,
        *,
        statuses: tuple[str, ...] = ("waiting_payment",),
    ) -> list[dict[str, Any]]:
        query = """
            SELECT *
            FROM orders
            WHERE customer_chat_id = ? AND closed_at IS NULL
        """
        params: list[Any] = [str(chat_id)]
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            query += f" AND status IN ({placeholders})"
            params.extend(statuses)
        query += " ORDER BY created_at ASC, id ASC"
        with self.read_connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_dict(row) or {} for row in rows]

    def cancel_open_orders_for_chat(
        self,
        chat_id: int | str,
        *,
        statuses: tuple[str, ...] = ("waiting_payment",),
    ) -> list[dict[str, Any]]:
        allowed_statuses = tuple(
            s for s in statuses if s in ("waiting_payment", "auto_provision", "pending_provision", "failed")
        )
        if not allowed_statuses:
            return []
        placeholders = ",".join("?" for _ in allowed_statuses)
        cancelled: list[dict[str, Any]] = []
        with self.transaction() as conn:
            rows = conn.execute(
                f"""
                SELECT *
                FROM orders
                WHERE customer_chat_id = ?
                  AND closed_at IS NULL
                  AND status IN ({placeholders})
                ORDER BY created_at ASC, id ASC
                """,
                [str(chat_id), *allowed_statuses],
            ).fetchall()
            for row in rows:
                order = self._row_to_dict(row) or {}
                pid = str(order.get("public_id") or "")
                if not pid:
                    continue
                try:
                    self.transition_order(
                        pid,
                        "cancelled",
                        expected_from=allowed_statuses,
                        actor="chat_cancel",
                        reason="cancel_open_orders_for_chat",
                        conn=conn,
                    )
                    cancelled.append(order)
                except OrderStateError:
                    continue
        return cancelled

    def expire_waiting_payment_orders_for_chat(
        self,
        chat_id: int | str,
        *,
        older_than_seconds: int,
    ) -> list[dict[str, Any]]:
        cutoff = now_ts() - int(older_than_seconds)
        expired: list[dict[str, Any]] = []
        with self.transaction() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM orders
                WHERE customer_chat_id = ?
                  AND closed_at IS NULL
                  AND status = 'waiting_payment'
                  AND created_at <= ?
                ORDER BY created_at ASC, id ASC
                """,
                (str(chat_id), cutoff),
            ).fetchall()
            for row in rows:
                order = self._row_to_dict(row) or {}
                pid = str(order.get("public_id") or "")
                if not pid:
                    continue
                try:
                    self.transition_order(
                        pid,
                        "cancelled",
                        expected_from=("waiting_payment",),
                        actor="chat_expire",
                        reason="expire_waiting_payment_orders_for_chat",
                        conn=conn,
                    )
                    expired.append(order)
                except OrderStateError:
                    continue
        return expired

    def get_order_by_manager_message(self, manager_chat_id: int | str, manager_message_id: int) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM orders
                WHERE manager_chat_id = ? AND manager_message_id = ?
                ORDER BY updated_at DESC
                LIMIT 1
                """,
                (str(manager_chat_id), int(manager_message_id)),
            ).fetchone()
        return self._row_to_dict(row)

    def _get_profile_by(
        self,
        column: str,
        value: str,
        miss_key: str,
        allow_absent_sync: bool,
        sync_on_miss: bool,
    ) -> dict[str, Any] | None:
        if column not in ("public_id", "xui_email", "xui_sub_id"):
            raise ValueError(f"Unsupported profile lookup column: {column}")
        sql = f"SELECT * FROM profiles WHERE {column} = ? ORDER BY id DESC LIMIT 1"
        with self.read_connection() as conn:
            row = conn.execute(sql, (value,)).fetchone()
        dict_row = self._row_to_dict(row)
        is_stale_or_expired = (
            dict_row is not None
            and (dict_row.get("status") == "expired" or (dict_row.get("expires_at") and dict_row["expires_at"] < time.time()))
        )
        if (dict_row is None or is_stale_or_expired) and sync_on_miss and self._replica_mgr is not None:
            # If row is absent, validate format; if row is expired, allow renewal check with 60s cooldown
            if (dict_row is not None or allow_absent_sync) and self._should_miss_sync(miss_key, cooldown=60.0):
                self._replica_mgr.force_sync(min_interval=2.0)
                with self.read_connection() as conn:
                    row = conn.execute(sql, (value,)).fetchone()
                dict_row = self._row_to_dict(row)
        return dict_row

    def get_profile(self, public_id_value: str, sync_on_miss: bool = True) -> dict[str, Any] | None:
        pid = str(public_id_value or "").strip()
        return self._get_profile_by(
            "public_id",
            public_id_value,
            f"prf:{pid}",
            bool(PUBLIC_ID_RE.match(pid)),
            sync_on_miss,
        )

    def get_profile_by_xui_email(self, xui_email: str, sync_on_miss: bool = True) -> dict[str, Any] | None:
        raw_email = str(xui_email or "").strip().lower()
        return self._get_profile_by(
            "xui_email",
            xui_email,
            f"xui:{raw_email}",
            bool(raw_email),
            sync_on_miss,
        )

    def get_profile_by_xui_sub_id(self, xui_sub_id: str, sync_on_miss: bool = True) -> dict[str, Any] | None:
        """Resolve a profile directly by its stored xui_sub_id (even after X-UI client purge)."""
        clean_sub = str(xui_sub_id or "").strip()
        if not clean_sub:
            return None
        return self._get_profile_by(
            "xui_sub_id",
            clean_sub,
            f"xsub:{clean_sub}",
            bool(XUI_SUB_ID_RE.match(clean_sub)),
            sync_on_miss,
        )

    def get_profile_owner(self, profile_public_id: str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM profile_owners WHERE profile_public_id = ?",
                (profile_public_id,),
            ).fetchone()
        return self._row_to_dict(row)

    def get_order_for_profile(self, profile_public_id: str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT o.*
                FROM orders o
                JOIN profiles p ON p.id = o.provisioned_profile_id
                WHERE p.public_id = ?
                ORDER BY o.created_at DESC, o.id DESC
                LIMIT 1
                """,
                (profile_public_id,),
            ).fetchone()
        return self._row_to_dict(row)

    def link_profile_owner(
        self,
        *,
        profile_public_id: str,
        user_id: int | str,
        chat_id: int | str,
        source_order_public_id: str | None = None,
        allow_reassign: bool = False,
    ) -> bool:
        now = now_ts()
        uid = str(user_id)
        cid = str(chat_id)
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT user_id FROM profile_owners WHERE profile_public_id = ?",
                (profile_public_id,),
            ).fetchone()
            if existing is not None and str(existing["user_id"]) != uid and not allow_reassign:
                return False
            conn.execute(
                """
                INSERT INTO profile_owners(
                  profile_public_id, user_id, chat_id, source_order_public_id, created_at, updated_at
                )
                VALUES(?, ?, ?, ?, ?, ?)
                ON CONFLICT(profile_public_id) DO UPDATE SET
                  user_id = excluded.user_id,
                  chat_id = excluded.chat_id,
                  source_order_public_id = COALESCE(excluded.source_order_public_id, profile_owners.source_order_public_id),
                  updated_at = excluded.updated_at
                """,
                (
                    profile_public_id,
                    uid,
                    cid,
                    source_order_public_id,
                    now,
                    now,
                ),
            )
        return True

    def get_latest_renewable_profile_for_user(
        self,
        user_id: int | str,
        *,
        excluded_notes: tuple[str, ...] = (),
    ) -> dict[str, Any] | None:
        query = """
            SELECT p.*
            FROM profile_owners po
            JOIN profiles p ON p.public_id = po.profile_public_id
            WHERE po.user_id = ?
              AND p.status != 'deleted'
        """
        params: list[Any] = [str(user_id)]
        if excluded_notes:
            placeholders = ",".join("?" for _ in excluded_notes)
            query += f" AND (p.notes IS NULL OR p.notes NOT IN ({placeholders}))"
            params.extend(excluded_notes)
        query += """
            ORDER BY
              CASE WHEN p.expires_at >= ? THEN 0 ELSE 1 END ASC,
              po.id DESC,
              p.id DESC
            LIMIT 1
        """
        params.append(now_ts())
        with self.read_connection() as conn:
            row = conn.execute(query, params).fetchone()
        return self._row_to_dict(row)

    def update_order_status(
        self,
        public_id_value: str,
        status: str,
        *,
        closed: bool = False,
        actor: str = "legacy",
        reason: str | None = None,
    ) -> None:
        """Backwards-compatible wrapper that now enforces the order FSM.

        v1 blindly overwrote ``status`` (audit C-01): a cancelled/expired order
        could be flipped back to delivered, and two concurrent confirms both
        succeeded. All writes now go through :meth:`transition_order`.
        """
        self.transition_order(public_id_value, status, actor=actor, reason=reason)

    def attach_manager_message(self, public_id_value: str, manager_chat_id: int | str, manager_message_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE orders
                SET manager_chat_id = ?, manager_message_id = ?, updated_at = ?
                WHERE public_id = ?
                """,
                (str(manager_chat_id), manager_message_id, now_ts(), public_id_value),
            )

    def clear_order_customer_contact(self, public_id_value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE orders
                SET customer_chat_id = NULL, updated_at = ?
                WHERE public_id = ?
                """,
                (now_ts(), public_id_value),
            )

    def create_profile(
        self,
        *,
        xui_inbound_id: int,
        transport: str,
        profile_mode: str,
        family_label: str | None,
        xui_email: str,
        xui_client_id: str,
        xui_sub_id: str | None = None,
        expires_at: int,
        notes: str = "",
        awg_quota_bytes: int = 0,
        awg_reset_at: int | None = None,
        device_limit: int | None = None,
    ) -> dict[str, Any]:
        now = now_ts()
        public = public_id("prf")
        reset_at = awg_reset_at if awg_reset_at is not None else expires_at
        quota_val = int(awg_quota_bytes or 0)
        if device_limit is not None:
            eff_device_limit = max(1, min(9, int(device_limit)))
        elif quota_val >= AWG_TIER_QUOTAS_BYTES[9]:
            eff_device_limit = 9
        elif quota_val >= AWG_TIER_QUOTAS_BYTES[6]:
            eff_device_limit = 6
        else:
            eff_device_limit = 3

        with self.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO profiles(
                  public_id, xui_inbound_id, transport, profile_mode, family_label,
                  xui_email, xui_client_id, xui_sub_id, status, created_at, expires_at, last_renewed_at, notes,
                  awg_quota_bytes, awg_used_bytes, awg_reset_at, device_limit
                )
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    public,
                    xui_inbound_id,
                    transport,
                    profile_mode,
                    family_label,
                    xui_email,
                    xui_client_id,
                    (xui_sub_id or "").strip() or None,
                    now,
                    expires_at,
                    now,
                    notes or None,
                    quota_val,
                    reset_at,
                    eff_device_limit,
                ),
            )
            row = conn.execute("SELECT * FROM profiles WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return self._row_to_dict(row) or {}

    def ensure_profile_for_xui_client(
        self,
        xui_inbound_id: int,
        client: dict[str, Any],
        transport: str = "tcp",
    ) -> dict[str, Any]:
        email = str(client.get("email") or "").strip()
        if not email:
            raise ValueError("XUI client has no email")

        existing = self.get_profile_by_xui_email(email)
        if existing:
            return existing

        expiry_ms = int(client.get("expiryTime") or 0)
        expires_at = expiry_ms // 1000 if expiry_ms > 0 else (now_ts() + 30 * 86400)
        client_id = str(client.get("id") or client.get("password") or email)
        mode = "family" if not (email.startswith("anon-") or email.startswith("ord_")) else "anonymous"

        return self.create_profile(
            xui_inbound_id=int(xui_inbound_id),
            transport=transport,
            profile_mode=mode,
            family_label=email if mode == "family" else None,
            xui_email=email,
            xui_client_id=client_id,
            expires_at=expires_at,
            notes="auto_sync_from_xui",
        )

    def link_order_profile(self, order_public_id: str, profile_public_id: str) -> None:
        with self._connect() as conn:
            profile_row = conn.execute(
                "SELECT id FROM profiles WHERE public_id = ?",
                (profile_public_id,),
            ).fetchone()
            if profile_row is None:
                raise KeyError(profile_public_id)
            conn.execute(
                """
                UPDATE orders
                SET provisioned_profile_id = ?, updated_at = ?
                WHERE public_id = ?
                """,
                (profile_row["id"], now_ts(), order_public_id),
            )

    def extend_profile(
        self,
        profile_public_id: str,
        expires_at: int,
        *,
        reset_awg_quota: bool = True,
        device_limit: int | None = None,
    ) -> dict[str, Any]:
        now = now_ts()
        set_clauses = [
            "expires_at = ?",
            "last_renewed_at = ?",
            "status = 'active'",
            "deleted_at = NULL",
        ]
        params: list[Any] = [int(expires_at), now]
        if reset_awg_quota:
            set_clauses.extend(["awg_used_bytes = 0", "awg_reset_at = ?"])
            params.append(int(expires_at))
        if device_limit is not None:
            eff_limit = max(1, min(9, int(device_limit)))
            set_clauses.extend(["device_limit = ?", "awg_quota_bytes = ?"])
            params.extend([eff_limit, default_awg_quota_bytes_for_devices(eff_limit)])
        params.append(profile_public_id)
        with self._connect() as conn:
            conn.execute(
                f"""
                UPDATE profiles
                SET {", ".join(set_clauses)}
                WHERE public_id = ? AND status != 'deleted'
                """,
                tuple(params),
            )
            row = conn.execute("SELECT * FROM profiles WHERE public_id = ?", (profile_public_id,)).fetchone()
        return self._row_to_dict(row) or {}

    def get_profile_for_order(self, order_public_id: str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT p.*
                FROM orders o
                JOIN profiles p ON p.id = o.provisioned_profile_id
                WHERE o.public_id = ?
                LIMIT 1
                """,
                (order_public_id,),
            ).fetchone()
        return self._row_to_dict(row)

    def record_admin_action(
        self,
        *,
        action_type: str,
        target_type: str,
        target_public_id: str,
        actor: str,
        meta: dict[str, Any] | None = None,
    ) -> None:
        payload = json.dumps(meta or {}, ensure_ascii=False, separators=(",", ":"))
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO admin_actions(action_type, target_type, target_public_id, actor, created_at, meta_json)
                VALUES(?, ?, ?, ?, ?, ?)
                """,
                (action_type, target_type, target_public_id, actor, now_ts(), payload),
            )

    def get_last_admin_action(
        self,
        *,
        action_type: str,
        target_type: str,
        target_public_id: str,
    ) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM admin_actions
                WHERE action_type = ? AND target_type = ? AND target_public_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT 1
                """,
                (action_type, target_type, target_public_id),
            ).fetchone()
        return self._row_to_dict(row)

    def list_expired_profiles(
        self,
        *,
        status: str = "active",
        notes: str | None = None,
        expires_before: int | None = None,
    ) -> list[dict[str, Any]]:
        cutoff = now_ts() if expires_before is None else int(expires_before)
        query = """
            SELECT *
            FROM profiles
            WHERE status = ? AND expires_at <= ?
        """
        params: list[Any] = [status, cutoff]
        if notes is not None:
            query += " AND notes = ?"
            params.append(notes)
        query += " ORDER BY expires_at ASC, id ASC"
        with self.read_connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_dict(row) or {} for row in rows]

    def expire_past_due_profiles(self, now: int | None = None) -> list[dict[str, Any]]:
        cutoff = now_ts() if now is None else int(now)
        # Fast read-only check first to prevent opening idle write transactions
        with self.read_connection() as rconn:
            has_due = rconn.execute(
                """
                SELECT 1
                FROM profiles
                WHERE status = 'active' AND expires_at > 0 AND expires_at <= ?
                LIMIT 1
                """,
                (cutoff,),
            ).fetchone()
        if not has_due:
            return []
        with self.transaction() as conn:
            updated = conn.execute(
                """
                UPDATE profiles
                SET status = 'expired'
                WHERE status = 'active' AND expires_at > 0 AND expires_at <= ?
                RETURNING id
                """,
                (cutoff,),
            ).fetchall()
            if not updated:
                return []
            updated_ids = [int(r["id"]) for r in updated]
            placeholders = ", ".join("?" for _ in updated_ids)
            rows = conn.execute(
                f"""
                SELECT p.*, po.chat_id AS owner_chat_id
                FROM profiles p
                LEFT JOIN profile_owners po ON po.profile_public_id = p.public_id
                WHERE p.id IN ({placeholders})
                ORDER BY p.expires_at ASC, p.id ASC
                """,
                updated_ids,
            ).fetchall()
            return [self._row_to_dict(row) or {} for row in rows]

    def mark_profile_expired(self, public_id_value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE profiles
                SET status = 'expired'
                WHERE public_id = ? AND status = 'active'
                """,
                (public_id_value,),
            )

    def list_profiles_due_for_reminder(
        self,
        *,
        reminder_kind: str,
        now: int,
        horizon_seconds: int,
        excluded_notes: tuple[str, ...] = (),
    ) -> list[dict[str, Any]]:
        query = """
            SELECT
              p.*,
              po.user_id AS owner_user_id,
              po.chat_id AS owner_chat_id,
              po.source_order_public_id AS owner_source_order_public_id
            FROM profiles p
            JOIN profile_owners po ON po.profile_public_id = p.public_id
            LEFT JOIN profile_reminders pr
              ON pr.profile_public_id = p.public_id
             AND pr.reminder_kind = ?
            WHERE p.status = 'active'
              AND p.expires_at > ?
              AND p.expires_at <= ?
              AND pr.id IS NULL
        """
        params: list[Any] = [reminder_kind, int(now), int(now) + int(horizon_seconds)]
        if excluded_notes:
            placeholders = ",".join("?" for _ in excluded_notes)
            query += f" AND (p.notes IS NULL OR p.notes NOT IN ({placeholders}))"
            params.extend(excluded_notes)
        query += " ORDER BY p.expires_at ASC, p.id ASC"
        with self.read_connection() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_dict(row) or {} for row in rows]

    def mark_profile_reminder_sent(self, profile_public_id: str, reminder_kind: str, *, sent_at: int | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO profile_reminders(profile_public_id, reminder_kind, sent_at)
                VALUES(?, ?, ?)
                """,
                (profile_public_id, reminder_kind, int(sent_at or now_ts())),
            )

    def mark_profile_deleted(self, public_id_value: str) -> None:
        deleted_at = now_ts()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE profiles
                SET status = 'deleted', deleted_at = ?
                WHERE public_id = ? AND status != 'deleted'
                """,
                (deleted_at, public_id_value),
            )

    def get_trial_redemption(self, user_id: int | str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM trial_redemptions WHERE user_id = ?",
                (str(user_id),),
            ).fetchone()
        return self._row_to_dict(row)

    def claim_trial_redemption(
        self,
        *,
        user_id: int | str,
        chat_id: int | str,
        transport: str = "tcp",
    ) -> tuple[bool, dict[str, Any]]:
        """Exactly-once trial claim.

        v1 did SELECT-then-INSERT under a deferred transaction, so two parallel
        /start taps from the same user could both pass the check (audit C-04).
        Now a single ``INSERT ... ON CONFLICT DO UPDATE ... WHERE status NOT IN``
        executed under BEGIN IMMEDIATE decides the winner in the database.
        """
        now = now_ts()
        with self.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO trial_redemptions(user_id, chat_id, status, transport, created_at, updated_at)
                VALUES(?, ?, 'claimed', ?, ?, ?)
                ON CONFLICT(user_id) DO UPDATE SET
                  chat_id = excluded.chat_id,
                  status = 'claimed',
                  transport = excluded.transport,
                  updated_at = excluded.updated_at,
                  meta_json = '{}'
                WHERE trial_redemptions.status NOT IN ('claimed', 'delivered')
                """,
                (str(user_id), str(chat_id), transport, now, now),
            )
            claimed = cur.rowcount == 1
            row = conn.execute(
                "SELECT * FROM trial_redemptions WHERE user_id = ?",
                (str(user_id),),
            ).fetchone()
        return claimed, self._row_to_dict(row) or {}

    def mark_trial_delivered(self, *, user_id: int | str, profile_public_id: str, order_public_id: str | None = None) -> None:
        now = now_ts()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE trial_redemptions
                SET status = 'delivered', profile_public_id = ?, order_public_id = ?,
                    updated_at = ?, delivered_at = ?
                WHERE user_id = ?
                """,
                (profile_public_id, order_public_id, now, now, str(user_id)),
            )

    def mark_trial_failed(self, *, user_id: int | str, error: str) -> None:
        payload = json.dumps({"error": error[:500]}, ensure_ascii=False, separators=(",", ":"))
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE trial_redemptions
                SET status = 'failed', updated_at = ?, meta_json = ?
                WHERE user_id = ?
                """,
                (now_ts(), payload, str(user_id)),
            )

    def get_referrer_by_user(self, user_id: int | str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM referrers WHERE user_id = ?", (str(user_id),)).fetchone()
        return self._row_to_dict(row)

    def get_referrer_by_id(self, referrer_id: int) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM referrers WHERE id = ?", (int(referrer_id),)).fetchone()
        return self._row_to_dict(row)

    def find_referrer_by_code(self, code: str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM referrers WHERE code = ? AND status = 'active'", (code,)).fetchone()
        return self._row_to_dict(row)

    def ensure_referrer(
        self,
        *,
        user_id: int | str,
        chat_id: int | str,
        commission_percent: int = 10,
    ) -> dict[str, Any]:
        now = now_ts()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM referrers WHERE user_id = ?", (str(user_id),)).fetchone()
            if row is not None:
                conn.execute(
                    """
                    UPDATE referrers
                    SET chat_id = ?, updated_at = ?
                    WHERE user_id = ?
                    """,
                    (str(chat_id), now, str(user_id)),
                )
                row = conn.execute("SELECT * FROM referrers WHERE user_id = ?", (str(user_id),)).fetchone()
                return self._row_to_dict(row) or {}

            for _ in range(20):
                code = public_id("ref", 8)
                try:
                    cursor = conn.execute(
                        """
                        INSERT INTO referrers(user_id, chat_id, code, commission_percent, created_at, updated_at)
                        VALUES(?, ?, ?, ?, ?, ?)
                        """,
                        (str(user_id), str(chat_id), code, int(commission_percent), now, now),
                    )
                    row = conn.execute("SELECT * FROM referrers WHERE id = ?", (cursor.lastrowid,)).fetchone()
                    return self._row_to_dict(row) or {}
                except sqlite3.IntegrityError:
                    continue
        raise RuntimeError("Failed to generate unique referral code")

    def get_referrer_by_code(self, code: str) -> dict[str, Any] | None:
        clean = (code or "").strip()
        if not clean:
            return None
        with self.read_connection() as conn:
            row = conn.execute(
                "SELECT * FROM referrers WHERE code = ? AND status = 'active'",
                (clean,),
            ).fetchone()
        return self._row_to_dict(row)

    def get_referrer(self, referrer_id: int) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM referrers WHERE id = ?", (int(referrer_id),)).fetchone()
        return self._row_to_dict(row)

    def count_delivered_paid_orders(
        self,
        *,
        customer_chat_id: int | str | None = None,
        customer_email: str | None = None,
    ) -> int:
        clauses = []
        params: list[Any] = []
        if customer_chat_id is not None and str(customer_chat_id).strip():
            chat_key = str(customer_chat_id).strip()
            clauses.append("o.customer_chat_id = ?")
            params.append(chat_key)
            clauses.append(
                "o.public_id IN ("
                "SELECT po.source_order_public_id FROM profile_owners po "
                "WHERE (po.user_id = ? OR po.chat_id = ?) "
                "AND po.source_order_public_id IS NOT NULL"
                ")"
            )
            params.extend([chat_key, chat_key])
            clauses.append(
                "o.provisioned_profile_id IN ("
                "SELECT p.id FROM profile_owners po "
                "JOIN profiles p ON p.public_id = po.profile_public_id "
                "WHERE po.user_id = ? OR po.chat_id = ?"
                ")"
            )
            params.extend([chat_key, chat_key])
        if customer_email is not None and str(customer_email).strip():
            clauses.append("LOWER(o.customer_email) = ?")
            params.append(str(customer_email).strip().lower())
        if not clauses:
            return 0
        where_clause = " OR ".join(clauses)
        with self.read_connection() as conn:
            row = conn.execute(
                f"""
                SELECT COUNT(DISTINCT o.id) AS c FROM orders o
                WHERE ({where_clause})
                  AND o.final_price_rub > 0
                  AND o.status = 'delivered'
                """,
                params,
            ).fetchone()
        return int(row["c"]) if row else 0

    def get_referral_attribution_for_user(self, user_id: int | str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT a.*, r.code AS referrer_code, r.user_id AS referrer_user_id,
                       r.chat_id AS referrer_chat_id, r.commission_percent
                FROM referral_attributions a
                JOIN referrers r ON r.id = a.referrer_id
                WHERE a.referred_user_id = ?
                LIMIT 1
                """,
                (str(user_id),),
            ).fetchone()
        return self._row_to_dict(row)

    def attach_referral(
        self,
        *,
        code: str,
        referred_user_id: int | str,
        referred_chat_id: int | str,
    ) -> tuple[str, dict[str, Any] | None]:
        now = now_ts()
        with self._connect() as conn:
            ref_row = conn.execute(
                "SELECT * FROM referrers WHERE code = ? AND status = 'active'",
                (code,),
            ).fetchone()
            if ref_row is None:
                return "not_found", None
            referrer = self._row_to_dict(ref_row) or {}
            if str(referrer["user_id"]) == str(referred_user_id):
                return "self", referrer

            # Anti-retroactive protection (Requirement 5):
            # Check if user has existing completed or waiting paid orders, including
            # anonymous orders whose customer_chat_id was cleared after delivery.
            user_key = str(referred_user_id).strip()
            chat_key = str(referred_chat_id).strip()
            prior_order = conn.execute(
                """
                SELECT 1 FROM orders o
                WHERE (
                    o.customer_chat_id = ?
                    OR o.customer_chat_id = ?
                    OR LOWER(o.customer_email) = ?
                    OR o.public_id IN (
                        SELECT po.source_order_public_id
                        FROM profile_owners po
                        WHERE (po.user_id IN (?, ?) OR po.chat_id IN (?, ?))
                          AND po.source_order_public_id IS NOT NULL
                    )
                    OR o.provisioned_profile_id IN (
                        SELECT p.id
                        FROM profile_owners po
                        JOIN profiles p ON p.public_id = po.profile_public_id
                        WHERE po.user_id IN (?, ?) OR po.chat_id IN (?, ?)
                    )
                )
                  AND o.final_price_rub > 0
                  AND o.status IN ('delivered', 'waiting_payment')
                LIMIT 1
                """,
                (
                    user_key,
                    chat_key,
                    user_key.lower(),
                    user_key,
                    chat_key,
                    user_key,
                    chat_key,
                    user_key,
                    chat_key,
                    user_key,
                    chat_key,
                ),
            ).fetchone()
            if prior_order is not None:
                return "already_customer", None

            existing = conn.execute(
                """
                SELECT a.*, r.code AS referrer_code, r.user_id AS referrer_user_id,
                       r.chat_id AS referrer_chat_id, r.commission_percent
                FROM referral_attributions a
                JOIN referrers r ON r.id = a.referrer_id
                WHERE a.referred_user_id = ?
                LIMIT 1
                """,
                (str(referred_user_id),),
            ).fetchone()
            if existing is not None:
                return "exists", self._row_to_dict(existing)

            cursor = conn.execute(
                """
                INSERT INTO referral_attributions(
                  referrer_id, referred_user_id, referred_chat_id, source_code, created_at
                )
                VALUES(?, ?, ?, ?, ?)
                """,
                (int(referrer["id"]), str(referred_user_id), str(referred_chat_id), code, now),
            )
            attribution_id = cursor.lastrowid
            row = conn.execute(
                """
                SELECT a.*, r.code AS referrer_code, r.user_id AS referrer_user_id,
                       r.chat_id AS referrer_chat_id, r.commission_percent
                FROM referral_attributions a
                JOIN referrers r ON r.id = a.referrer_id
                WHERE a.id = ?
                """,
                (attribution_id,),
            ).fetchone()
        return "created", self._row_to_dict(row)

    def create_referral_ledger_for_order(
        self,
        order: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, int, int]:
        customer_chat_id = order.get("customer_chat_id")
        customer_email = str(order.get("customer_email") or "").strip().lower()
        final_price = int(order.get("final_price_rub") or 0)
        kind = str(order.get("kind") or "")

        meta = order.get("meta_json") or {}
        if isinstance(meta, str):
            try:
                meta = json.loads(meta)
            except Exception:
                meta = {}

        if final_price <= 0 or kind not in {"purchase", "renewal"}:
            return None, 0, 0
        if meta.get("source") == "trial":
            return None, 0, 0

        with self._connect() as conn:
            referrer_id: int | None = None
            commission_percent: int = 10
            attribution_id: int | None = None
            attribution_first_order: str | None = None

            # Step 1: customer_chat_id in referral_attributions
            if customer_chat_id:
                row = conn.execute(
                    """
                    SELECT a.id, a.first_order_public_id, r.id AS referrer_id, r.commission_percent
                    FROM referral_attributions a
                    JOIN referrers r ON r.id = a.referrer_id
                    WHERE a.referred_user_id = ? AND r.status = 'active'
                    LIMIT 1
                    """,
                    (str(customer_chat_id),),
                ).fetchone()
                if row:
                    referrer_id = int(row["referrer_id"])
                    commission_percent = int(row["commission_percent"] or 10)
                    attribution_id = int(row["id"])
                    attribution_first_order = row["first_order_public_id"]

            # Step 2: customer_email in referral_attributions
            if not referrer_id and customer_email:
                row = conn.execute(
                    """
                    SELECT a.id, a.first_order_public_id, r.id AS referrer_id, r.commission_percent
                    FROM referral_attributions a
                    JOIN referrers r ON r.id = a.referrer_id
                    WHERE LOWER(a.referred_user_id) = ? AND r.status = 'active'
                    LIMIT 1
                    """,
                    (customer_email,),
                ).fetchone()
                if row:
                    referrer_id = int(row["referrer_id"])
                    commission_percent = int(row["commission_percent"] or 10)
                    attribution_id = int(row["id"])
                    attribution_first_order = row["first_order_public_id"]

            # Step 3: meta_json["referrer_id"]
            if not referrer_id and meta.get("referrer_id"):
                try:
                    ref_candidate = int(meta["referrer_id"])
                    row = conn.execute(
                        "SELECT id, commission_percent FROM referrers WHERE id = ? AND status = 'active'",
                        (ref_candidate,),
                    ).fetchone()
                    if row:
                        referrer_id = int(row["id"])
                        commission_percent = int(row["commission_percent"] or 10)
                except (ValueError, TypeError):
                    pass

            # Step 4: For renewals, lookup provisioned_profile_id -> find initial purchase order / profile owner
            if not referrer_id and kind == "renewal" and order.get("provisioned_profile_id"):
                prof_id = int(order["provisioned_profile_id"])
                # 4a. Look up earlier order for this profile
                earlier_order = conn.execute(
                    """
                    SELECT customer_chat_id, customer_email, meta_json
                    FROM orders
                    WHERE provisioned_profile_id = ? AND id != ?
                    ORDER BY id ASC LIMIT 1
                    """,
                    (prof_id, int(order.get("id") or 0)),
                ).fetchone()
                if earlier_order:
                    earlier_chat_id = earlier_order["customer_chat_id"]
                    earlier_email = str(earlier_order["customer_email"] or "").strip().lower()
                    earlier_meta = earlier_order["meta_json"] or {}
                    if isinstance(earlier_meta, str):
                        try:
                            earlier_meta = json.loads(earlier_meta)
                        except Exception:
                            earlier_meta = {}

                    if earlier_chat_id:
                        row = conn.execute(
                            """
                            SELECT r.id AS referrer_id, r.commission_percent
                            FROM referral_attributions a
                            JOIN referrers r ON r.id = a.referrer_id
                            WHERE a.referred_user_id = ? AND r.status = 'active'
                            LIMIT 1
                            """,
                            (str(earlier_chat_id),),
                        ).fetchone()
                        if row:
                            referrer_id = int(row["referrer_id"])
                            commission_percent = int(row["commission_percent"] or 10)

                    if not referrer_id and earlier_email:
                        row = conn.execute(
                            """
                            SELECT r.id AS referrer_id, r.commission_percent
                            FROM referral_attributions a
                            JOIN referrers r ON r.id = a.referrer_id
                            WHERE LOWER(a.referred_user_id) = ? AND r.status = 'active'
                            LIMIT 1
                            """,
                            (earlier_email,),
                        ).fetchone()
                        if row:
                            referrer_id = int(row["referrer_id"])
                            commission_percent = int(row["commission_percent"] or 10)

                    if not referrer_id and earlier_meta.get("referrer_id"):
                        try:
                            row = conn.execute(
                                "SELECT id, commission_percent FROM referrers WHERE id = ? AND status = 'active'",
                                (int(earlier_meta["referrer_id"]),),
                            ).fetchone()
                            if row:
                                referrer_id = int(row["id"])
                                commission_percent = int(row["commission_percent"] or 10)
                        except (ValueError, TypeError):
                            pass

                # 4b. If still not found, check profile_owners
                if not referrer_id:
                    owner_row = conn.execute(
                        """
                        SELECT po.user_id, po.chat_id
                        FROM profile_owners po
                        JOIN profiles p ON p.public_id = po.profile_public_id
                        WHERE p.id = ?
                        LIMIT 1
                        """,
                        (prof_id,),
                    ).fetchone()
                    if owner_row:
                        for uid in (owner_row["user_id"], owner_row["chat_id"]):
                            if uid and not referrer_id:
                                row = conn.execute(
                                    """
                                    SELECT r.id AS referrer_id, r.commission_percent
                                    FROM referral_attributions a
                                    JOIN referrers r ON r.id = a.referrer_id
                                    WHERE a.referred_user_id = ? AND r.status = 'active'
                                    LIMIT 1
                                    """,
                                    (str(uid),),
                                ).fetchone()
                                if row:
                                    referrer_id = int(row["referrer_id"])
                                    commission_percent = int(row["commission_percent"] or 10)

            if not referrer_id:
                return None, 0, 0

            amount = max(final_price * commission_percent // 100, 0)
            if amount <= 0:
                return None, 0, 0

            # Calculate old balance: total_earned - total_paid
            bal_row = conn.execute(
                """
                SELECT
                  COALESCE(le.total_earned, 0) - COALESCE(lp.total_paid, 0) AS balance_rub
                FROM (SELECT ? AS ref_id) x
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_earned
                  FROM referral_ledger
                  WHERE referrer_id = ?
                ) le ON 1=1
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_paid
                  FROM referral_payouts
                  WHERE referrer_id = ?
                ) lp ON 1=1
                """,
                (referrer_id, referrer_id, referrer_id),
            ).fetchone()
            old_balance = max(int(bal_row["balance_rub"]) if bal_row and bal_row["balance_rub"] is not None else 0, 0)

            payload = json.dumps(
                {
                    "order_transport": order.get("transport"),
                    "order_duration_days": order.get("duration_days"),
                    "device_limit": meta.get("device_limit"),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            )

            ref_user_key = str(customer_chat_id or customer_email or f"order_{order.get('public_id')}")
            try:
                cursor = conn.execute(
                    """
                    INSERT INTO referral_ledger(
                      referrer_id, referred_user_id, order_public_id, base_amount_rub,
                      amount_rub, commission_percent, created_at, meta_json
                    )
                    VALUES(?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        referrer_id,
                        ref_user_key,
                        str(order["public_id"]),
                        final_price,
                        amount,
                        commission_percent,
                        now_ts(),
                        payload,
                    ),
                )
                ledger_id = cursor.lastrowid
                new_balance = old_balance + amount
            except sqlite3.IntegrityError:
                # Idempotent replay
                row = conn.execute(
                    "SELECT * FROM referral_ledger WHERE order_public_id = ?",
                    (str(order["public_id"]),),
                ).fetchone()
                return self._row_to_dict(row), old_balance, old_balance

            if attribution_id and not attribution_first_order:
                conn.execute(
                    """
                    UPDATE referral_attributions
                    SET first_order_public_id = ?
                    WHERE id = ?
                    """,
                    (str(order["public_id"]), attribution_id),
                )

            row = conn.execute("SELECT * FROM referral_ledger WHERE id = ?", (ledger_id,)).fetchone()
            return self._row_to_dict(row), old_balance, new_balance

    def list_referral_balances(self) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT
                  r.id, r.user_id, r.chat_id, r.code, r.commission_percent, r.status,
                  u.username, u.first_name, u.last_name,
                  COALESCE(le.total_earned, 0) AS total_earned_rub,
                  COALESCE(lp.total_paid, 0) AS total_paid_rub,
                  MAX(COALESCE(le.total_earned, 0) - COALESCE(lp.total_paid, 0), 0) AS balance_rub,
                  COALESCE(le.pending_count, 0) AS pending_count,
                  COALESCE(ac.referred_count, 0) AS referred_count
                FROM referrers r
                LEFT JOIN telegram_users u ON u.user_id = r.user_id
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_earned, COUNT(*) AS pending_count
                  FROM referral_ledger
                  GROUP BY referrer_id
                ) le ON le.referrer_id = r.id
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_paid
                  FROM referral_payouts
                  GROUP BY referrer_id
                ) lp ON lp.referrer_id = r.id
                LEFT JOIN (
                  SELECT referrer_id, COUNT(*) AS referred_count
                  FROM referral_attributions
                  GROUP BY referrer_id
                ) ac ON ac.referrer_id = r.id
                ORDER BY balance_rub DESC, r.created_at ASC
                """
            ).fetchall()
        return [self._row_to_dict(row) or {} for row in rows]

    def get_referral_balance(self, referrer_id: int) -> dict[str, Any] | None:
        # Same columns/semantics as list_referral_balances(), but only for one referrer
        # (no GROUP BY over every referrer on each bot click).
        rid = int(referrer_id)
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT
                  r.id, r.user_id, r.chat_id, r.code, r.commission_percent, r.status,
                  u.username, u.first_name, u.last_name,
                  COALESCE(le.total_earned, 0) AS total_earned_rub,
                  COALESCE(lp.total_paid, 0) AS total_paid_rub,
                  MAX(COALESCE(le.total_earned, 0) - COALESCE(lp.total_paid, 0), 0) AS balance_rub,
                  COALESCE(le.pending_count, 0) AS pending_count,
                  COALESCE(ac.referred_count, 0) AS referred_count
                FROM referrers r
                LEFT JOIN telegram_users u ON u.user_id = r.user_id
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_earned, COUNT(*) AS pending_count
                  FROM referral_ledger WHERE referrer_id = ? GROUP BY referrer_id
                ) le ON le.referrer_id = r.id
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_paid
                  FROM referral_payouts WHERE referrer_id = ? GROUP BY referrer_id
                ) lp ON lp.referrer_id = r.id
                LEFT JOIN (
                  SELECT referrer_id, COUNT(*) AS referred_count
                  FROM referral_attributions WHERE referrer_id = ? GROUP BY referrer_id
                ) ac ON ac.referrer_id = r.id
                WHERE r.id = ?
                """,
                (rid, rid, rid, rid),
            ).fetchone()
        return self._row_to_dict(row)

    def create_referral_payout(
        self,
        *,
        referrer_id: int,
        actor: str,
        amount_rub: int | None = None,
    ) -> dict[str, Any] | None:
        now = now_ts()
        with self.transaction() as conn:
            # Calculate current debt
            bal_row = conn.execute(
                """
                SELECT
                  COALESCE(le.total_earned, 0) - COALESCE(lp.total_paid, 0) AS balance_rub
                FROM (SELECT ? AS ref_id) x
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_earned
                  FROM referral_ledger
                  WHERE referrer_id = ?
                ) le ON 1=1
                LEFT JOIN (
                  SELECT referrer_id, SUM(amount_rub) AS total_paid
                  FROM referral_payouts
                  WHERE referrer_id = ?
                ) lp ON 1=1
                """,
                (int(referrer_id), int(referrer_id), int(referrer_id)),
            ).fetchone()
            cur_balance = max(int(bal_row["balance_rub"]) if bal_row and bal_row["balance_rub"] is not None else 0, 0)
            if cur_balance <= 0:
                return None

            payout_amount = cur_balance if amount_rub is None else int(amount_rub)
            if payout_amount <= 0:
                return None
            if payout_amount > cur_balance:
                payout_amount = cur_balance

            cursor = conn.execute(
                """
                INSERT INTO referral_payouts(referrer_id, amount_rub, actor, created_at)
                VALUES(?, ?, ?, ?)
                """,
                (int(referrer_id), payout_amount, actor, now),
            )
            payout_id = int(cursor.lastrowid)

            # Cumulative calculation to mark covered referral_ledger rows as 'paid'
            new_total_paid_row = conn.execute(
                "SELECT SUM(amount_rub) AS total_paid FROM referral_payouts WHERE referrer_id = ?",
                (int(referrer_id),),
            ).fetchone()
            total_paid_so_far = int(new_total_paid_row["total_paid"] or 0) if new_total_paid_row else payout_amount

            all_ledger_rows = conn.execute(
                """
                SELECT id, amount_rub, status
                FROM referral_ledger
                WHERE referrer_id = ?
                ORDER BY created_at ASC, id ASC
                """,
                (int(referrer_id),),
            ).fetchall()

            ids_to_mark_paid = []
            cumulative = 0
            for r in all_ledger_rows:
                cumulative += int(r["amount_rub"])
                if cumulative <= total_paid_so_far and r["status"] == "pending":
                    ids_to_mark_paid.append(int(r["id"]))

            if ids_to_mark_paid:
                placeholders = ",".join("?" for _ in ids_to_mark_paid)
                conn.execute(
                    f"""
                    UPDATE referral_ledger
                    SET status = 'paid', paid_at = ?, payout_id = ?
                    WHERE id IN ({placeholders})
                    """,
                    [now, payout_id, *ids_to_mark_paid],
                )

            row = conn.execute("SELECT * FROM referral_payouts WHERE id = ?", (payout_id,)).fetchone()
        return self._row_to_dict(row)

    def get_profiles_due_for_email_reminder(self, reminder_kind: str, min_seconds_left: int, max_seconds_left: int) -> list[dict[str, Any]]:
        now = now_ts()
        min_ts = now + min_seconds_left
        max_ts = now + max_seconds_left
        with self.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT p.*, o.customer_email, o.public_id AS order_public_id, o.meta_json AS order_meta
                FROM profiles p
                JOIN orders o ON o.provisioned_profile_id = p.id
                LEFT JOIN profile_reminders pr ON pr.profile_public_id = p.public_id AND pr.reminder_kind = ?
                WHERE p.status = 'active'
                  AND p.expires_at >= ?
                  AND p.expires_at <= ?
                  AND o.customer_email != ''
                  AND pr.id IS NULL
                ORDER BY p.expires_at ASC
                """,
                (reminder_kind, min_ts, max_ts),
            ).fetchall()

        result = []
        for r in rows:
            d = self._row_to_dict(r)
            if not d:
                continue
            meta = json.loads(d.get("order_meta") or "{}") if isinstance(d.get("order_meta"), str) else (d.get("order_meta") or {})
            if meta.get("email_reminders", True):
                result.append(d)
        return result

    def get_profiles_due_for_expired_email(self, max_past_seconds: int = 86400 * 3) -> list[dict[str, Any]]:
        now = now_ts()
        cutoff_min = now - max_past_seconds
        with self.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT p.*, o.customer_email, o.public_id AS order_public_id, o.meta_json AS order_meta
                FROM profiles p
                JOIN orders o ON o.provisioned_profile_id = p.id
                LEFT JOIN profile_reminders pr ON pr.profile_public_id = p.public_id AND pr.reminder_kind = 'expired'
                WHERE (p.status = 'expired' OR (p.status = 'active' AND p.expires_at > 0 AND p.expires_at <= ?))
                  AND p.expires_at >= ?
                  AND o.customer_email != ''
                  AND pr.id IS NULL
                ORDER BY p.expires_at DESC
                """,
                (now, cutoff_min),
            ).fetchall()

        result = []
        for r in rows:
            d = self._row_to_dict(r)
            if not d:
                continue
            meta = json.loads(d.get("order_meta") or "{}") if isinstance(d.get("order_meta"), str) else (d.get("order_meta") or {})
            if meta.get("email_reminders", True):
                result.append(d)
        return result

    def record_profile_reminder(self, profile_public_id: str, reminder_kind: str) -> None:
        now = now_ts()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO profile_reminders(profile_public_id, reminder_kind, sent_at)
                VALUES(?, ?, ?)
                """,
                (profile_public_id, reminder_kind, now),
            )

    def get_active_profiles_by_customer_email(self, email: str) -> list[dict[str, Any]]:
        clean_email = (email or "").strip().lower()
        if not clean_email:
            return []
        with self.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT p.*, o.customer_email, o.public_id AS order_public_id, o.meta_json AS order_meta
                FROM profiles p
                JOIN orders o ON o.provisioned_profile_id = p.id
                WHERE LOWER(o.customer_email) = ?
                  AND o.status = 'delivered'
                  AND p.status != 'deleted'
                ORDER BY p.created_at ASC
                """,
                (clean_email,),
            ).fetchall()

        seen_profile_ids = set()
        result = []
        for r in rows:
            d = self._row_to_dict(r)
            if not d:
                continue
            pid = d.get("public_id")
            if pid and pid not in seen_profile_ids:
                seen_profile_ids.add(pid)
                result.append(d)
        return result

    # ------------------------------------------------------------------
    # AmneziaWG Device Slots & Traffic Ledger (Phase 1)
    # ------------------------------------------------------------------
    @staticmethod
    def sanitize_device_label(label: str, max_length: int = 16) -> str:
        """Валидация и очистка имени устройства от спецсимволов и XSS (1..16 символов)."""
        if not label:
            raise ValueError("Device label must not be empty")
        sanitized = re.sub(r'[<>"\'&;\\`]', "", str(label)).strip()
        if not sanitized:
            raise ValueError("Device label contains only invalid characters")
        if len(sanitized) > max_length:
            raise ValueError(f"Device label exceeds maximum length of {max_length} characters (got {len(sanitized)})")
        return sanitized

    def create_awg_slot(
        self,
        *,
        profile_public_id: str,
        slot_index: int,
        slot_label: str,
        public_key: str,
        private_key_enc: str,
        preshared_key: str | None = None,
        client_ip: str,
        enabled: bool = True,
        server_code: str = "nl",
    ) -> dict[str, Any]:
        idx = int(slot_index)
        if not (1 <= idx <= 9):
            raise ValueError(f"slot_index must be between 1 and 9, got {slot_index}")
        raw_label = (slot_label or "").strip()
        clean_label = self.sanitize_device_label(raw_label, 16) if raw_label else f"Устройство {idx}"
        clean_pubkey = (public_key or "").strip()
        if not clean_pubkey:
            raise ValueError("public_key must not be empty")
        clean_privkey = (private_key_enc or "").strip()
        if not clean_privkey:
            raise ValueError("private_key_enc must not be empty")
        clean_ip = (client_ip or "").strip()
        if not clean_ip:
            raise ValueError("client_ip must not be empty")
        srv_code = (server_code or "nl").strip().lower()

        now = now_ts()
        with self.transaction() as conn:
            # Validate profile existence and device tier
            p_row = conn.execute(
                "SELECT id, awg_quota_bytes, device_limit FROM profiles WHERE public_id = ? AND status != 'deleted'",
                (profile_public_id,),
            ).fetchone()
            if not p_row:
                raise KeyError(f"Profile '{profile_public_id}' not found or deleted")

            # Determine allowed device limit for profile
            prof_limit = int(p_row["device_limit"]) if ("device_limit" in p_row.keys() and p_row["device_limit"]) else 3
            if p_row["awg_quota_bytes"]:
                q_val = int(p_row["awg_quota_bytes"])
                if q_val >= AWG_TIER_QUOTAS_BYTES[9]:
                    prof_limit = max(prof_limit, 9)
                elif q_val >= AWG_TIER_QUOTAS_BYTES[6]:
                    prof_limit = max(prof_limit, 6)

            if idx > prof_limit:
                raise ValueError(f"slot_index {idx} exceeds profile device limit ({prof_limit})")

            # Check maximum active slots for this profile
            cnt_row = conn.execute(
                "SELECT COUNT(DISTINCT slot_index) AS cnt FROM awg_slots WHERE profile_public_id = ?",
                (profile_public_id,),
            ).fetchone()
            slot_exists_row = conn.execute(
                "SELECT id FROM awg_slots WHERE profile_public_id = ? AND slot_index = ?",
                (profile_public_id, idx),
            ).fetchone()
            if cnt_row and int(cnt_row["cnt"]) >= prof_limit and not slot_exists_row:
                raise ValueError(f"Profile has reached maximum allowed slots ({prof_limit})")

            # Check client_ip uniqueness on this server
            ip_row = conn.execute(
                "SELECT id FROM awg_slots WHERE server_code = ? AND client_ip = ?",
                (srv_code, clean_ip),
            ).fetchone()
            if ip_row:
                raise sqlite3.IntegrityError(f"client_ip '{clean_ip}' is already in use on server '{srv_code}'")

            from .security import encrypt_wg_secret
            encrypted_privkey = encrypt_wg_secret(clean_privkey)
            encrypted_psk = encrypt_wg_secret(preshared_key) if preshared_key else None

            cursor = conn.execute(
                """
                INSERT INTO awg_slots(
                  profile_public_id, slot_index, slot_label, public_key, private_key_enc,
                  preshared_key, client_ip, enabled, created_at, updated_at, server_code
                )
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    profile_public_id,
                    idx,
                    clean_label,
                    clean_pubkey,
                    encrypted_privkey,
                    encrypted_psk,
                    clean_ip,
                    1 if enabled else 0,
                    now,
                    now,
                    srv_code,
                ),
            )
            slot_id = cursor.lastrowid
            row = conn.execute("SELECT * FROM awg_slots WHERE id = ?", (slot_id,)).fetchone()
        return self._row_to_dict(row) or {}

    def get_awg_slot(self, slot_id: int) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM awg_slots WHERE id = ?", (int(slot_id),)).fetchone()
        return self._row_to_dict(row)

    def get_awg_slot_by_index(self, profile_public_id: str, slot_index: int, server_code: str | None = None) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            if server_code:
                row = conn.execute(
                    "SELECT * FROM awg_slots WHERE profile_public_id = ? AND slot_index = ? AND server_code = ?",
                    (profile_public_id, int(slot_index), str(server_code).strip().lower()),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM awg_slots WHERE profile_public_id = ? AND slot_index = ? ORDER BY enabled DESC, updated_at DESC LIMIT 1",
                    (profile_public_id, int(slot_index)),
                ).fetchone()
        return self._row_to_dict(row)

    def get_awg_slot_by_public_key(self, public_key: str) -> dict[str, Any] | None:
        clean_key = (public_key or "").strip()
        with self.read_connection() as conn:
            row = conn.execute("SELECT * FROM awg_slots WHERE public_key = ?", (clean_key,)).fetchone()
        return self._row_to_dict(row)

    def list_awg_slots(self, profile_public_id: str, active_only: bool = False) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            if active_only:
                rows = conn.execute(
                    "SELECT * FROM awg_slots WHERE profile_public_id = ? AND enabled = 1 ORDER BY slot_index ASC",
                    (profile_public_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM awg_slots
                    WHERE id IN (
                        SELECT id FROM (
                            SELECT id, slot_index,
                                   ROW_NUMBER() OVER (PARTITION BY slot_index ORDER BY enabled DESC, updated_at DESC) as rn
                            FROM awg_slots
                            WHERE profile_public_id = ?
                        ) WHERE rn = 1
                    )
                    ORDER BY slot_index ASC
                    """,
                    (profile_public_id,),
                ).fetchall()
        return [self._row_to_dict(r) for r in rows if r]

    def list_active_awg_slots(self, server_code: str | None = None) -> list[dict[str, Any]]:
        """List all active (enabled=1) AWG slots belonging to active, non-expired profiles,
        optionally filtered by server_code.
        Does NOT mask exceptions: on failure raises DatabaseQueryError.
        """
        try:
            now = now_ts()
            with self.read_connection() as conn:
                if server_code:
                    code = server_code.lower().strip()
                    rows = conn.execute(
                        """
                        SELECT s.* FROM awg_slots s
                        JOIN profiles p ON p.public_id = s.profile_public_id
                        WHERE s.enabled = 1
                          AND LOWER(s.server_code) = ?
                          AND p.status = 'active'
                          AND (p.expires_at <= 0 OR p.expires_at > ?)
                        ORDER BY s.id ASC
                        """,
                        (code, now),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT s.* FROM awg_slots s
                        JOIN profiles p ON p.public_id = s.profile_public_id
                        WHERE s.enabled = 1
                          AND p.status = 'active'
                          AND (p.expires_at <= 0 OR p.expires_at > ?)
                        ORDER BY s.id ASC
                        """,
                        (now,),
                    ).fetchall()
            return [self._row_to_dict(r) for r in rows if r]
        except Exception as exc:
            raise DatabaseQueryError(f"Database query failed in list_active_awg_slots: {exc}") from exc

    def has_verified_fresh_empty_awg_slots(self, server_code: str) -> bool:
        """Verify replica freshness (if configured) and confirm profiles exist while server_code has 0 active slots."""
        if self._replica_mgr is not None:
            verify_fn = getattr(self._replica_mgr, "verify_sync", None)
            if not callable(verify_fn):
                return False
            try:
                verify_fn()
            except Exception as exc:
                LOGGER.warning("Freshness verification failed before empty AWG reconcile on %s: %s", server_code, exc)
                return False

        try:
            now = now_ts()
            code = server_code.lower().strip()
            with self.read_connection() as conn:
                has_profiles = conn.execute(
                    "SELECT 1 FROM profiles WHERE status = 'active' AND (expires_at <= 0 OR expires_at > ?) LIMIT 1",
                    (now,),
                ).fetchone()
                if not has_profiles:
                    return False
                row = conn.execute(
                    """
                    SELECT 1 FROM awg_slots s
                    JOIN profiles p ON p.public_id = s.profile_public_id
                    WHERE s.enabled = 1
                      AND LOWER(s.server_code) = ?
                      AND p.status = 'active'
                      AND (p.expires_at <= 0 OR p.expires_at > ?)
                    LIMIT 1
                    """,
                    (code, now),
                ).fetchone()
            return row is None
        except Exception as exc:
            LOGGER.warning("Authoritative empty-slot check failed for %s: %s", server_code, exc)
            return False

    def list_all_awg_slot_configs(self, profile_public_id: str) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM awg_slots WHERE profile_public_id = ? ORDER BY slot_index ASC, server_code ASC",
                (profile_public_id,),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows if r]

    def switch_awg_slot_active_server(self, profile_public_id: str, slot_index: int, target_server: str) -> dict[str, Any] | None:
        idx = int(slot_index)
        target_srv = (target_server or "nl").strip().lower()
        now = now_ts()
        with self.transaction() as conn:
            conn.execute(
                "UPDATE awg_slots SET enabled = 0, updated_at = ? WHERE profile_public_id = ? AND slot_index = ? AND server_code != ?",
                (now, profile_public_id, idx, target_srv),
            )
            conn.execute(
                "UPDATE awg_slots SET enabled = 1, updated_at = ? WHERE profile_public_id = ? AND slot_index = ? AND server_code = ?",
                (now, profile_public_id, idx, target_srv),
            )
            row = conn.execute(
                "SELECT * FROM awg_slots WHERE profile_public_id = ? AND slot_index = ? AND server_code = ?",
                (profile_public_id, idx, target_srv),
            ).fetchone()
        return self._row_to_dict(row)

    def rename_awg_slot(self, slot_id: int, new_label: str) -> dict[str, Any] | None:
        clean_label = self.sanitize_device_label(new_label, 16)
        now = now_ts()
        with self.transaction() as conn:
            conn.execute(
                "UPDATE awg_slots SET slot_label = ?, updated_at = ? WHERE id = ?",
                (clean_label, now, int(slot_id)),
            )
            row = conn.execute("SELECT * FROM awg_slots WHERE id = ?", (int(slot_id),)).fetchone()
        return self._row_to_dict(row)

    def rename_awg_slot_by_index(self, profile_public_id: str, slot_index: int, new_label: str) -> dict[str, Any] | None:
        clean_label = self.sanitize_device_label(new_label, 16)
        now = now_ts()
        with self.transaction() as conn:
            conn.execute(
                "UPDATE awg_slots SET slot_label = ?, updated_at = ? WHERE profile_public_id = ? AND slot_index = ?",
                (clean_label, now, profile_public_id, int(slot_index)),
            )
            row = conn.execute(
                "SELECT * FROM awg_slots WHERE profile_public_id = ? AND slot_index = ? ORDER BY enabled DESC, updated_at DESC LIMIT 1",
                (profile_public_id, int(slot_index)),
            ).fetchone()
        return self._row_to_dict(row)

    def set_awg_slot_enabled(self, slot_id: int, enabled: bool) -> dict[str, Any] | None:
        now = now_ts()
        val = 1 if enabled else 0
        with self.transaction() as conn:
            conn.execute(
                "UPDATE awg_slots SET enabled = ?, updated_at = ? WHERE id = ?",
                (val, now, int(slot_id)),
            )
            row = conn.execute("SELECT * FROM awg_slots WHERE id = ?", (int(slot_id),)).fetchone()
        return self._row_to_dict(row)

    def set_awg_slot_enabled_by_index(self, profile_public_id: str, slot_index: int, enabled: bool) -> dict[str, Any] | None:
        now = now_ts()
        val = 1 if enabled else 0
        with self.transaction() as conn:
            conn.execute(
                "UPDATE awg_slots SET enabled = ?, updated_at = ? WHERE profile_public_id = ? AND slot_index = ?",
                (val, now, profile_public_id, int(slot_index)),
            )
            row = conn.execute(
                "SELECT * FROM awg_slots WHERE profile_public_id = ? AND slot_index = ?",
                (profile_public_id, int(slot_index)),
            ).fetchone()
        return self._row_to_dict(row)

    def delete_awg_slot(self, slot_id: int) -> bool:
        with self.transaction() as conn:
            cursor = conn.execute("DELETE FROM awg_slots WHERE id = ?", (int(slot_id),))
            return cursor.rowcount > 0

    def delete_awg_slot_by_index(self, profile_public_id: str, slot_index: int) -> bool:
        with self.transaction() as conn:
            cursor = conn.execute(
                "DELETE FROM awg_slots WHERE profile_public_id = ? AND slot_index = ?",
                (profile_public_id, int(slot_index)),
            )
            return cursor.rowcount > 0

    def get_used_awg_client_ips(self, server_code: str = "nl") -> set[str]:
        srv_code = (server_code or "nl").strip().lower()
        with self.read_connection() as conn:
            rows = conn.execute(
                "SELECT client_ip FROM awg_slots WHERE server_code = ?",
                (srv_code,),
            ).fetchall()
        return {str(r["client_ip"]) for r in rows if r and r["client_ip"]}

    def record_awg_traffic_delta(
        self,
        *,
        node_id: str,
        profile_public_id: str,
        slot_id: int | None = None,
        delta_rx_bytes: int = 0,
        delta_tx_bytes: int = 0,
        collected_at: int | None = None,
    ) -> dict[str, Any]:
        rx = max(0, int(delta_rx_bytes))
        tx = max(0, int(delta_tx_bytes))
        now = collected_at or now_ts()
        total = rx + tx
        with self.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO awg_traffic_ledger(
                  node_id, slot_id, profile_public_id, delta_rx_bytes, delta_tx_bytes, collected_at
                )
                VALUES(?, ?, ?, ?, ?, ?)
                """,
                (str(node_id), int(slot_id) if slot_id is not None else None, str(profile_public_id), rx, tx, now),
            )
            ledger_id = cursor.lastrowid
            if total > 0:
                conn.execute(
                    "UPDATE profiles SET awg_used_bytes = awg_used_bytes + ? WHERE public_id = ?",
                    (total, str(profile_public_id)),
                )
            row = conn.execute("SELECT * FROM awg_traffic_ledger WHERE id = ?", (ledger_id,)).fetchone()
        return self._row_to_dict(row) or {}

    def record_awg_traffic_deltas(self, deltas: list[dict[str, Any]]) -> int:
        if not deltas:
            return 0
        now = now_ts()
        with self.transaction() as conn:
            profile_increments: dict[str, int] = {}
            count = 0
            for item in deltas:
                node_id = str(item.get("node_id") or "unknown")
                profile_public_id = str(item["profile_public_id"])
                slot_id = item.get("slot_id")
                delta_rx = max(0, int(item.get("delta_rx_bytes", item.get("delta_rx", 0))))
                delta_tx = max(0, int(item.get("delta_tx_bytes", item.get("delta_tx", 0))))
                ts = int(item.get("collected_at") or now)

                conn.execute(
                    """
                    INSERT INTO awg_traffic_ledger(
                      node_id, slot_id, profile_public_id, delta_rx_bytes, delta_tx_bytes, collected_at
                    )
                    VALUES(?, ?, ?, ?, ?, ?)
                    """,
                    (node_id, int(slot_id) if slot_id is not None else None, profile_public_id, delta_rx, delta_tx, ts),
                )
                total = delta_rx + delta_tx
                profile_increments[profile_public_id] = profile_increments.get(profile_public_id, 0) + total
                count += 1

            for pid, inc in profile_increments.items():
                if inc > 0:
                    conn.execute(
                        "UPDATE profiles SET awg_used_bytes = awg_used_bytes + ? WHERE public_id = ?",
                        (inc, pid),
                    )
        return count

    def get_awg_profile_quota(self, profile_public_id: str) -> dict[str, Any] | None:
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT public_id, awg_quota_bytes, awg_used_bytes, awg_reset_at, expires_at, status
                FROM profiles
                WHERE public_id = ?
                """,
                (profile_public_id,),
            ).fetchone()
        if not row:
            return None
        quota = int(row["awg_quota_bytes"] or 0)
        used = int(row["awg_used_bytes"] or 0)
        reset_at = row["awg_reset_at"] or row["expires_at"]
        remaining = max(0, quota - used) if quota > 0 else 0
        is_exceeded = (used >= quota) if quota > 0 else False
        usage_pct = round((used / quota) * 100.0, 2) if quota > 0 else 0.0
        return {
            "profile_public_id": str(row["public_id"]),
            "awg_quota_bytes": quota,
            "awg_used_bytes": used,
            "awg_reset_at": int(reset_at) if reset_at else None,
            "remaining_bytes": remaining,
            "is_exceeded": is_exceeded,
            "usage_percent": usage_pct,
            "status": str(row["status"]),
        }

    def set_awg_profile_quota(
        self,
        profile_public_id: str,
        quota_bytes: int,
        reset_at: int | None = None,
    ) -> dict[str, Any] | None:
        with self.transaction() as conn:
            if reset_at is not None:
                conn.execute(
                    """
                    UPDATE profiles
                    SET awg_quota_bytes = ?, awg_reset_at = ?
                    WHERE public_id = ?
                    """,
                    (int(quota_bytes), int(reset_at), profile_public_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE profiles
                    SET awg_quota_bytes = ?
                    WHERE public_id = ?
                    """,
                    (int(quota_bytes), profile_public_id),
                )
        return self.get_awg_profile_quota(profile_public_id)

    def reset_awg_monthly_quota(
        self,
        profile_public_id: str,
        new_reset_at: int | None = None,
    ) -> dict[str, Any] | None:
        with self.transaction() as conn:
            if new_reset_at is not None:
                conn.execute(
                    """
                    UPDATE profiles
                    SET awg_used_bytes = 0, awg_reset_at = ?
                    WHERE public_id = ?
                    """,
                    (int(new_reset_at), profile_public_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE profiles
                    SET awg_used_bytes = 0
                    WHERE public_id = ?
                    """,
                    (profile_public_id,),
                )
        return self.get_awg_profile_quota(profile_public_id)

    def ensure_awg_cycle_up_to_date(
        self,
        profile_public_id: str,
        *,
        now_override: int | None = None,
    ) -> dict[str, Any] | None:
        """Проверяет 30-дневный цикл AmneziaWG профиля и автоматически сбрасывает/синхронизирует
        счётчик awg_used_bytes при переходе в новый 30-дневный расчётный период."""
        from .quota import CYCLE_SECONDS, get_quota_cycle_info

        now = int(now_override if now_override is not None else now_ts())
        with self.read_connection() as conn:
            row = conn.execute(
                """
                SELECT id, public_id, created_at, expires_at, last_renewed_at,
                       awg_quota_bytes, awg_used_bytes, awg_reset_at, status
                FROM profiles
                WHERE public_id = ?
                """,
                (profile_public_id,),
            ).fetchone()
        if not row:
            return None

        prof = self._row_to_dict(row) or {}
        cycle = get_quota_cycle_info(prof, now_ts=now)
        next_reset_utc = int(cycle["next_reset_utc"])
        current_cycle_start_utc = int(cycle.get("current_cycle_start_utc", next_reset_utc - CYCLE_SECONDS))
        cur_reset_at = int(prof.get("awg_reset_at") or 0)
        cur_used = int(prof.get("awg_used_bytes") or 0)

        # Цикл требует сброса/выравнивания, если:
        # 1) awg_reset_at не задан или уже наступил (cur_reset_at <= now), ИЛИ
        # 2) awg_reset_at был ошибочно выставлен равным далёкому expires_at (> next_reset_utc + 86400),
        #    и с момента старта подписки уже прошёл хотя бы один 30-дневный цикл.
        cycle_rolled_over = (cur_reset_at <= now) or (
            cur_reset_at > next_reset_utc + 86400 and current_cycle_start_utc > int(prof.get("created_at") or 0)
        )
        needs_reset_ts_fix = cur_reset_at != next_reset_utc and (
            cur_reset_at <= now or cur_reset_at > next_reset_utc + 86400
        )

        if not cycle_rolled_over and not needs_reset_ts_fix:
            return self.get_awg_profile_quota(profile_public_id)

        new_used = cur_used
        if cycle_rolled_over:
            # Считаем реальный трафик из журнала awg_traffic_ledger строго за текущий 30-дневный цикл,
            # игнорируя аномальные дампы счётчиков (> 10 ГБ за один 60-секундный тик после потери state-файла).
            MAX_SINGLE_TICK_BYTES = 10 * 1024 * 1024 * 1024
            with self.read_connection() as conn:
                sum_row = conn.execute(
                    """
                    SELECT COALESCE(SUM(delta_rx_bytes + delta_tx_bytes), 0) AS cycle_bytes
                    FROM awg_traffic_ledger
                    WHERE profile_public_id = ?
                      AND collected_at >= ?
                      AND (delta_rx_bytes + delta_tx_bytes) < ?
                    """,
                    (profile_public_id, current_cycle_start_utc, MAX_SINGLE_TICK_BYTES),
                ).fetchone()
                new_used = int(sum_row["cycle_bytes"] or 0) if sum_row else 0

        with self.transaction() as conn:
            conn.execute(
                """
                UPDATE profiles
                SET awg_used_bytes = ?, awg_reset_at = ?
                WHERE public_id = ?
                """,
                (new_used, next_reset_utc, profile_public_id),
            )
            quota_bytes = int(prof.get("awg_quota_bytes") or 0)
            if str(prof.get("status") or "active") == "active" and (quota_bytes <= 0 or new_used < quota_bytes):
                # Re-enable ONLY one (most recently updated) slot per slot_index that currently has
                # NO active country, so country-switched disabled slots are never resurrected.
                inactive_indices = conn.execute(
                    """
                    SELECT DISTINCT slot_index
                    FROM awg_slots
                    WHERE profile_public_id = ?
                    GROUP BY slot_index
                    HAVING MAX(enabled) = 0
                    """,
                    (profile_public_id,),
                ).fetchall()
                for idx_row in inactive_indices:
                    slot_idx = int(idx_row["slot_index"])
                    latest = conn.execute(
                        """
                        SELECT id FROM awg_slots
                        WHERE profile_public_id = ? AND slot_index = ?
                        ORDER BY updated_at DESC, id DESC
                        LIMIT 1
                        """,
                        (profile_public_id, slot_idx),
                    ).fetchone()
                    if latest:
                        conn.execute(
                            "UPDATE awg_slots SET enabled = 1, updated_at = ? WHERE id = ?",
                            (now, int(latest["id"])),
                        )

        return self.get_awg_profile_quota(profile_public_id)

    def get_or_update_xui_cycle_traffic(
        self,
        profile_public_id: str,
        raw_used_bytes: int,
        cycle_info: dict[str, Any] | None = None,
    ) -> int:
        """Рассчитывает трафик основного профиля (X-UI) строго за текущий 30-дневный период.
        Автоматически фиксирует baseline при наступлении нового расчетного месяца."""
        from .quota import get_quota_cycle_info
        from .security import now_ts

        now = now_ts()
        try:
            with self.read_connection() as conn:
                row = conn.execute(
                    """
                    SELECT public_id, created_at, expires_at, xui_traffic_baseline, xui_reset_at
                    FROM profiles
                    WHERE public_id = ?
                    """,
                    (profile_public_id,),
                ).fetchone()
        except sqlite3.OperationalError:
            with self.transaction() as conn:
                self._ensure_column(conn, "profiles", "xui_traffic_baseline", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(conn, "profiles", "xui_reset_at", "INTEGER")
                row = conn.execute(
                    """
                    SELECT public_id, created_at, expires_at, xui_traffic_baseline, xui_reset_at
                    FROM profiles
                    WHERE public_id = ?
                    """,
                    (profile_public_id,),
                ).fetchone()
        if not row:
            return max(0, int(raw_used_bytes))

        prof = self._row_to_dict(row) or {}
        cycle = cycle_info or get_quota_cycle_info(prof, now_ts=now)
        next_reset_utc = int(cycle.get("next_reset_utc") or (now + 30 * 86400))
        cur_reset_at = int(prof.get("xui_reset_at") or 0)
        cur_baseline = int(prof.get("xui_traffic_baseline") or 0)
        raw_int = max(0, int(raw_used_bytes))

        # Новый расчетный период наступил, либо первичная привязка baseline
        cycle_rolled_over = (cur_reset_at <= now) or (cur_reset_at == 0)

        if cycle_rolled_over:
            with self.transaction() as conn:
                conn.execute(
                    """
                    UPDATE profiles
                    SET xui_traffic_baseline = ?, xui_reset_at = ?
                    WHERE public_id = ?
                    """,
                    (raw_int, next_reset_utc, profile_public_id),
                )
            return 0

        # Если счётчик в X-UI был принудительно сброшен ниже baseline — самовосстановление
        if raw_int < cur_baseline:
            with self.transaction() as conn:
                conn.execute(
                    """
                    UPDATE profiles
                    SET xui_traffic_baseline = 0
                    WHERE public_id = ?
                    """,
                    (profile_public_id,),
                )
            return raw_int

        return max(0, raw_int - cur_baseline)

    def get_awg_traffic_ledger(
        self,
        profile_public_id: str,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        with self.read_connection() as conn:
            rows = conn.execute(
                """
                SELECT l.*, s.slot_label, s.slot_index
                FROM awg_traffic_ledger l
                LEFT JOIN awg_slots s ON s.id = l.slot_id
                WHERE l.profile_public_id = ?
                ORDER BY l.collected_at DESC, l.id DESC
                LIMIT ?
                """,
                (profile_public_id, max(1, int(limit))),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows if r]

    def get_awg_traffic_summary(
        self,
        profile_public_id: str,
        since_ts: int | None = None,
    ) -> dict[str, Any]:
        with self.read_connection() as conn:
            if since_ts is not None:
                row = conn.execute(
                    """
                    SELECT
                      COALESCE(SUM(delta_rx_bytes), 0) AS total_rx,
                      COALESCE(SUM(delta_tx_bytes), 0) AS total_tx
                    FROM awg_traffic_ledger
                    WHERE profile_public_id = ? AND collected_at >= ?
                    """,
                    (profile_public_id, int(since_ts)),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT
                      COALESCE(SUM(delta_rx_bytes), 0) AS total_rx,
                      COALESCE(SUM(delta_tx_bytes), 0) AS total_tx
                    FROM awg_traffic_ledger
                    WHERE profile_public_id = ?
                    """,
                    (profile_public_id,),
                ).fetchone()
        total_rx = int(row["total_rx"] or 0) if row else 0
        total_tx = int(row["total_tx"] or 0) if row else 0
        return {
            "profile_public_id": profile_public_id,
            "total_rx_bytes": total_rx,
            "total_tx_bytes": total_tx,
            "total_bytes": total_rx + total_tx,
        }

    def try_acquire_cluster_lease(self, lease_name: str, holder_node: str, ttl_seconds: int = 90) -> bool:
        """Бессерверная координация фоновых задач через Turso: только одна живая нода выполняет рассылку."""
        now = now_ts()
        expires = now + int(ttl_seconds)
        try:
            with self.read_connection() as rconn:
                cur_lease = rconn.execute(
                    "SELECT holder_node, expires_at FROM cluster_leases WHERE lease_name = ?",
                    (lease_name,),
                ).fetchone()
            if cur_lease and cur_lease["holder_node"] != holder_node and int(cur_lease["expires_at"] or 0) > now:
                return False

            with self.transaction() as conn:
                conn.execute(
                    """
                    INSERT INTO cluster_leases(lease_name, holder_node, expires_at, updated_at)
                    VALUES(?, ?, ?, ?)
                    ON CONFLICT(lease_name) DO UPDATE SET
                        holder_node = excluded.holder_node,
                        expires_at = excluded.expires_at,
                        updated_at = excluded.updated_at
                    WHERE cluster_leases.expires_at <= ? OR cluster_leases.holder_node = ?
                    """,
                    (lease_name, holder_node, expires, now, now, holder_node),
                )
                row = conn.execute(
                    "SELECT holder_node, expires_at FROM cluster_leases WHERE lease_name = ?",
                    (lease_name,),
                ).fetchone()
                if row and row["holder_node"] == holder_node and row["expires_at"] == expires:
                    return True
                return False
        except Exception as exc:
            LOGGER.warning("Could not acquire cluster lease %s for %s: %s", lease_name, holder_node, exc)
            return False

