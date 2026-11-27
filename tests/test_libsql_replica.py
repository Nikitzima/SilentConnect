from __future__ import annotations

import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
VPN_SHOP_DIR = REPO_ROOT / "vpn-shop"
if str(VPN_SHOP_DIR) not in sys.path:
    sys.path.insert(0, str(VPN_SHOP_DIR))

from vpn_shop.libsql_replica import (
    LibsqlCursorWrapper,
    LibsqlRow,
    LibsqlConnectionProxy,
    LibsqlReplicaManager,
)
from vpn_shop.store import Store, ORDER_TRANSITIONS


class LibsqlRowAndCursorTests(unittest.TestCase):
    def test_libsql_row_behavior(self) -> None:
        cols = ["id", "public_id", "email"]
        vals = (1, "ord_123", "user@example.com")
        row = LibsqlRow(cols, vals)

        self.assertEqual(row["public_id"], "ord_123")
        self.assertEqual(row[1], "ord_123")
        self.assertEqual(row.keys(), cols)
        self.assertEqual([row[c] for c in cols], list(vals))
        self.assertEqual(dict(zip(row.keys(), [row[c] for c in cols])), {"id": 1, "public_id": "ord_123", "email": "user@example.com"})

    def test_libsql_cursor_wrapper(self) -> None:
        raw_cur = MagicMock()
        raw_cur.description = [("col_a",), ("col_b",)]
        raw_cur.fetchone.return_value = ("val1", "val2")
        raw_cur.fetchall.return_value = [("val1", "val2"), ("val3", "val4")]
        raw_cur.rowcount = 2
        raw_cur.lastrowid = 10

        cur = LibsqlCursorWrapper(raw_cur)
        self.assertEqual(cur.rowcount, 2)
        self.assertEqual(cur.lastrowid, 10)

        one = cur.fetchone()
        self.assertIsNotNone(one)
        self.assertEqual(one["col_a"], "val1")

        all_rows = cur.fetchall()
        self.assertEqual(len(all_rows), 2)
        self.assertEqual(all_rows[1]["col_b"], "val4")


class LibsqlConnectionProxyTests(unittest.TestCase):
    def test_transaction_lifecycle_and_in_transaction(self) -> None:
        mock_mgr = MagicMock()
        mock_mgr._lock = MagicMock()
        mock_mgr._conn = MagicMock()

        proxy = LibsqlConnectionProxy(mock_mgr)
        self.assertFalse(proxy.in_transaction)

        # BEGIN acquires lock
        proxy.execute("BEGIN IMMEDIATE;")
        mock_mgr._lock.acquire.assert_called_once()
        self.assertTrue(proxy.in_transaction)

        # COMMIT releases lock
        proxy.execute("COMMIT;")
        self.assertFalse(proxy.in_transaction)
        mock_mgr._lock.release.assert_called_once()

        # Close
        proxy.close()
        self.assertTrue(proxy._closed)
        self.assertEqual(mock_mgr._lock.release.call_count, 1)

    def test_integrity_error_wrapping(self) -> None:
        mock_mgr = MagicMock()
        mock_mgr._lock = MagicMock()
        mock_mgr._conn = MagicMock()
        mock_mgr._conn.execute.side_effect = RuntimeError("UNIQUE constraint failed: orders.public_id")

        proxy = LibsqlConnectionProxy(mock_mgr)
        with self.assertRaises(sqlite3.IntegrityError):
            proxy.execute("INSERT INTO orders (public_id) VALUES ('ord_123')")
        proxy.close()

    def test_force_sync_called_on_commit_if_wrote(self) -> None:
        mock_mgr = MagicMock()
        mock_mgr._lock = MagicMock()
        mock_mgr._conn = MagicMock()

        proxy = LibsqlConnectionProxy(mock_mgr)
        proxy.execute("INSERT INTO orders (public_id) VALUES ('test')")
        self.assertTrue(proxy._wrote)

        proxy.commit()
        mock_mgr.force_sync.assert_called_once()
        self.assertFalse(proxy._wrote)
        proxy.close()

    def test_autocommit_on_close_if_wrote_and_not_in_transaction(self) -> None:
        mock_mgr = MagicMock()
        mock_mgr._lock = MagicMock()
        mock_mgr._conn = MagicMock()

        proxy = LibsqlConnectionProxy(mock_mgr)
        proxy.execute("UPDATE orders SET status = 'delivered' WHERE public_id = 'ord_1'")
        self.assertTrue(proxy._wrote)
        self.assertFalse(proxy.in_transaction)

        proxy.close()
        mock_mgr._conn.commit.assert_called_once()
        mock_mgr.force_sync.assert_called_once()
        self.assertTrue(proxy._closed)

    def test_force_sync_respects_min_interval_cooldown(self) -> None:
        mgr = object.__new__(LibsqlReplicaManager)
        mgr._sync_lock = threading.Lock()
        mgr._exec_lock = threading.RLock()
        mgr._sync_interval = 900.0
        mgr._last_sync_at = time.monotonic()
        mgr._conn = MagicMock()

        # Immediate repeat force_sync with min_interval should NOT call conn.sync()
        mgr.force_sync(min_interval=2.0)
        mgr._conn.sync.assert_not_called()

        # After cooldown passes, conn.sync() is called
        mgr._last_sync_at = time.monotonic() - 3.0
        mgr.force_sync(min_interval=2.0)
        mgr._conn.sync.assert_called_once()


class StoreReplicaReadRetryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = Path(self.tmp.name)
        self.tmp.close()

    def tearDown(self) -> None:
        self.db_path.unlink(missing_ok=True)

    def test_order_transitions_contain_pending_provision(self) -> None:
        self.assertIn("pending_provision", ORDER_TRANSITIONS["waiting_payment"])
        self.assertIn("pending_provision", ORDER_TRANSITIONS["auto_provision"])
        self.assertIn("pending_provision", ORDER_TRANSITIONS["provisioning"])
        self.assertIn("provisioning", ORDER_TRANSITIONS["pending_provision"])
        self.assertIn("delivered", ORDER_TRANSITIONS["pending_provision"])
        self.assertIn("failed", ORDER_TRANSITIONS["pending_provision"])
        self.assertIn("cancelled", ORDER_TRANSITIONS["pending_provision"])

    def test_read_after_remote_write_retry(self) -> None:
        store = Store(self.db_path)
        store.init()

        mock_replica = MagicMock()
        store._replica_mgr = mock_replica

        # get_order misses first time, then succeeds on retry after force_sync
        call_count = 0
        original_connect = store._connect

        from contextlib import contextmanager

        @contextmanager
        def mock_connect():
            nonlocal call_count
            call_count += 1
            mock_conn = MagicMock()
            mock_cur = MagicMock()
            if call_count == 1:
                mock_cur.fetchone.return_value = None
            else:
                cols = ["public_id", "status"]
                mock_cur.fetchone.return_value = LibsqlRow(cols, ("ord_sync_123", "waiting_payment"))
            mock_conn.execute.return_value = mock_cur
            yield mock_conn

        with patch.object(store, "read_connection", side_effect=mock_connect):
            order = store.get_order("ord_sync_123")
            self.assertIsNotNone(order)
            self.assertEqual(order["public_id"], "ord_sync_123")
            mock_replica.force_sync.assert_called_once()
            self.assertEqual(call_count, 2)

    def test_get_profile_read_miss_triggers_sync(self) -> None:
        store = Store(self.db_path)
        store.init()

        mock_replica = MagicMock()
        store._replica_mgr = mock_replica

        call_count = 0
        from contextlib import contextmanager

        @contextmanager
        def mock_connect():
            nonlocal call_count
            call_count += 1
            mock_conn = MagicMock()
            mock_cur = MagicMock()
            if call_count == 1:
                mock_cur.fetchone.return_value = None
            else:
                cols = ["public_id", "status", "expires_at"]
                mock_cur.fetchone.return_value = LibsqlRow(cols, ("prf_test_sync", "active", time.time() + 3600))
            mock_conn.execute.return_value = mock_cur
            yield mock_conn

        with patch.object(store, "read_connection", side_effect=mock_connect):
            prof = store.get_profile("prf_test_sync")
            self.assertIsNotNone(prof)
            self.assertEqual(prof["public_id"], "prf_test_sync")
            mock_replica.force_sync.assert_called_once()
            self.assertEqual(call_count, 2)

    def test_get_profile_expired_triggers_renewal_sync(self) -> None:
        store = Store(self.db_path)
        store.init()

        mock_replica = MagicMock()
        store._replica_mgr = mock_replica

        call_count = 0
        from contextlib import contextmanager

        @contextmanager
        def mock_connect():
            nonlocal call_count
            call_count += 1
            mock_conn = MagicMock()
            mock_cur = MagicMock()
            if call_count == 1:
                cols = ["public_id", "status", "expires_at"]
                mock_cur.fetchone.return_value = LibsqlRow(cols, ("prf_renewed", "expired", time.time() - 100))
            else:
                cols = ["public_id", "status", "expires_at"]
                mock_cur.fetchone.return_value = LibsqlRow(cols, ("prf_renewed", "active", time.time() + 86400))
            mock_conn.execute.return_value = mock_cur
            yield mock_conn

        with patch.object(store, "read_connection", side_effect=mock_connect):
            prof = store.get_profile("prf_renewed")
            self.assertIsNotNone(prof)
            self.assertEqual(prof["status"], "active")
            mock_replica.force_sync.assert_called_once()
            self.assertEqual(call_count, 2)

    def test_begin_failure_clears_tx_state_and_releases_lock(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock
        mgr._conn = MagicMock()
        mgr._conn.execute.side_effect = RuntimeError("database is locked")

        proxy = LibsqlConnectionProxy(mgr)
        with self.assertRaises(sqlite3.OperationalError):
            proxy.execute("BEGIN IMMEDIATE")

        self.assertFalse(proxy.in_transaction)
        self.assertFalse(proxy._tx_lock_held)
        acquired = mgr._exec_lock.acquire(blocking=False)
        self.assertTrue(acquired, "Lock must be released when BEGIN fails")
        if acquired:
            mgr._exec_lock.release()

    def test_begin_stream_lost_releases_lock_before_reconnect_and_retries(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock
        mgr._conn = MagicMock()
        begin_cur = MagicMock()
        begin_cur.description = None
        begin_cur.rowcount = 0
        begin_cur.lastrowid = None

        reconnect_saw_unlocked = []

        def check_unlocked_reconnect():
            acquired = mgr._exec_lock.acquire(blocking=False)
            reconnect_saw_unlocked.append(acquired)
            if acquired:
                mgr._exec_lock.release()

        mgr.reconnect.side_effect = check_unlocked_reconnect
        mgr._conn.execute.side_effect = [RuntimeError("Hrana: stream not found"), begin_cur]

        proxy = LibsqlConnectionProxy(mgr)
        proxy.execute("BEGIN IMMEDIATE")

        self.assertTrue(proxy.in_transaction)
        self.assertTrue(proxy._tx_lock_held)
        self.assertEqual(reconnect_saw_unlocked, [True])
        mgr.reconnect.assert_called_once()
        proxy.rollback()
        self.assertFalse(proxy._tx_lock_held)

    def test_stream_lost_retry_on_execute_and_commit(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock
        mgr._conn = MagicMock()
        ok_cur = MagicMock()
        ok_cur.description = [("val",)]
        ok_cur.fetchone.return_value = (42,)
        ok_cur.fetchall.return_value = [(42,)]
        mgr._conn.execute.side_effect = [RuntimeError("Connection reset by peer"), ok_cur]

        proxy = LibsqlConnectionProxy(mgr)
        res = proxy.execute("SELECT 42").fetchone()
        self.assertEqual(res[0], 42)
        mgr.reconnect.assert_called_once()

        mgr.reconnect.reset_mock()
        mgr._conn.commit.side_effect = [RuntimeError("stream not found"), None]
        proxy._wrote = True
        proxy.commit()
        mgr.reconnect.assert_called_once()
        mgr.force_sync.assert_called_once()

    def test_verify_sync_propagates_network_error(self) -> None:
        mgr = LibsqlReplicaManager.__new__(LibsqlReplicaManager)
        mgr._sync_lock = threading.Lock()
        mgr._exec_lock = threading.Lock()
        mgr._ro_pool = __import__("queue").Queue(maxsize=4)
        mgr._last_sync_at = 0.0
        mgr._conn = MagicMock()
        mgr._conn.sync.side_effect = RuntimeError("network unreachable")

        with self.assertRaises(RuntimeError):
            mgr.verify_sync()

    def test_verify_sync_closes_old_conn_before_reconnect(self) -> None:
        mgr = LibsqlReplicaManager.__new__(LibsqlReplicaManager)
        mgr._sync_lock = threading.Lock()
        mgr._exec_lock = threading.Lock()
        mgr._ro_pool = __import__("queue").Queue(maxsize=4)
        mgr._last_sync_at = 0.0
        old_conn = MagicMock()
        old_conn.sync.side_effect = RuntimeError("Hrana: stream not found")
        new_conn = MagicMock()
        mgr._conn = old_conn

        def fake_connect():
            mgr._conn = new_conn

        with patch.object(mgr, "_connect_replica", side_effect=fake_connect):
            mgr.verify_sync()

        old_conn.close.assert_called_once()
        new_conn.sync.assert_called_once()

    def test_implicit_write_holds_tx_lock_until_commit_preventing_nested_begin_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_file = Path(td) / "shared_deferred.db"
            raw_conn = sqlite3.connect(db_file, isolation_level="DEFERRED", check_same_thread=False)
            raw_conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY AUTOINCREMENT, val TEXT)")
            raw_conn.commit()

            mgr = MagicMock()
            mgr._exec_lock = threading.Lock()
            mgr._lock = mgr._exec_lock
            mgr._conn = raw_conn

            errors = []
            t1_wrote = threading.Event()

            def thread1():
                p1 = LibsqlConnectionProxy(mgr)
                try:
                    p1.execute("INSERT INTO items (val) VALUES (?)", ("from_implicit",))
                    t1_wrote.set()
                    time.sleep(0.06)
                    p1.commit()
                except Exception as exc:
                    errors.append(exc)
                finally:
                    p1.close()

            def thread2():
                t1_wrote.wait(timeout=2.0)
                p2 = LibsqlConnectionProxy(mgr)
                try:
                    p2.execute("BEGIN IMMEDIATE")
                    p2.execute("INSERT INTO items (val) VALUES (?)", ("from_begin",))
                    p2.commit()
                except Exception as exc:
                    errors.append(exc)
                finally:
                    p2.close()

            t1 = threading.Thread(target=thread1)
            t2 = threading.Thread(target=thread2)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)

            self.assertEqual(errors, [])
            rows = [r[0] for r in raw_conn.execute("SELECT val FROM items ORDER BY id").fetchall()]
            self.assertEqual(rows, ["from_implicit", "from_begin"])
            raw_conn.close()

    def test_begin_recovers_from_invalid_state_started_with_txn(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock
        wedged_conn = MagicMock()
        wedged_conn.execute.side_effect = ValueError("connection has reached an invalid state, started with Txn")
        fresh_conn = MagicMock()
        fresh_cur = MagicMock()
        fresh_cur.description = None
        fresh_cur.rowcount = 0
        fresh_cur.lastrowid = None
        fresh_conn.execute.return_value = fresh_cur
        mgr._conn = wedged_conn

        reconnect_saw_unlocked = []

        def do_reconnect():
            acquired = mgr._exec_lock.acquire(blocking=False)
            reconnect_saw_unlocked.append(acquired)
            if acquired:
                mgr._exec_lock.release()
            mgr._conn = fresh_conn

        mgr.reconnect.side_effect = do_reconnect

        proxy = LibsqlConnectionProxy(mgr)
        proxy.execute("BEGIN;")

        self.assertEqual(reconnect_saw_unlocked, [True])
        mgr.reconnect.assert_called_once()
        self.assertTrue(proxy.in_transaction)
        fresh_conn.execute.assert_called_once_with("BEGIN;")
        proxy.rollback()

    def test_rollback_failure_releases_lock_and_reconnects_preventing_wedged_txn(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock

        class WedgingFakeConn:
            def __init__(self, fail_rollback: bool) -> None:
                self.in_txn = False
                self.wedged = False
                self.fail_rollback = fail_rollback

            def execute(self, sql: str, params=()):
                stmt = sql.strip().upper()
                if stmt.startswith("BEGIN"):
                    if self.wedged:
                        raise ValueError("connection has reached an invalid state, started with Txn")
                    self.in_txn = True
                    return MagicMock(description=None, rowcount=0, lastrowid=None)
                if "FAIL_SECOND" in sql:
                    raise RuntimeError('Hrana: `api error: `status=404 Not Found, body={"error":"stream not found: 937cfc08:317387"}``')
                return MagicMock(description=[("id",)], fetchone=lambda: (1,), fetchall=lambda: [(1,)], rowcount=1, lastrowid=1)

            def commit(self) -> None:
                self.in_txn = False

            def rollback(self) -> None:
                if self.fail_rollback:
                    self.wedged = True
                    raise RuntimeError("Hrana: stream not found during rollback")
                self.in_txn = False

        old_conn = WedgingFakeConn(fail_rollback=True)
        new_conn = WedgingFakeConn(fail_rollback=False)
        mgr._conn = old_conn
        reconnect_saw_unlocked = []

        def do_reconnect():
            acquired = mgr._exec_lock.acquire(blocking=False)
            reconnect_saw_unlocked.append(acquired)
            if acquired:
                mgr._exec_lock.release()
            mgr._conn = new_conn

        mgr.reconnect.side_effect = do_reconnect

        p1 = LibsqlConnectionProxy(mgr)
        p1.execute("BEGIN;")
        p1.execute("SELECT 1")
        with self.assertRaises(sqlite3.OperationalError):
            p1.execute("SELECT FAIL_SECOND")
        p1.rollback()
        p1.close()

        self.assertEqual(reconnect_saw_unlocked, [True])
        mgr.reconnect.assert_called_once()

        p2 = LibsqlConnectionProxy(mgr)
        p2.execute("BEGIN;")
        p2.execute("INSERT INTO orders (id) VALUES (1)")
        p2.commit()
        p2.close()

    def test_first_statement_in_tx_stream_lost_reconnects_and_restarts_tx(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock

        stale_conn = MagicMock()
        stale_conn.execute.side_effect = [
            MagicMock(description=None, rowcount=0, lastrowid=None),  # BEGIN;
            ValueError('Hrana: `api error: `status=404 Not Found, body={"error":"stream not found: 937cfc08:317387"}``'),
        ]

        fresh_cur = MagicMock()
        fresh_cur.description = [("code",)]
        fresh_cur.fetchone.return_value = ("REF1",)
        fresh_cur.fetchall.return_value = [("REF1",)]
        fresh_conn = MagicMock()
        fresh_conn.execute.side_effect = [
            MagicMock(description=None, rowcount=0, lastrowid=None),  # BEGIN; on reconnected conn
            fresh_cur,  # retried SELECT
        ]
        mgr._conn = stale_conn

        reconnect_saw_unlocked = []

        def do_reconnect():
            acquired = mgr._exec_lock.acquire(blocking=False)
            reconnect_saw_unlocked.append(acquired)
            if acquired:
                mgr._exec_lock.release()
            mgr._conn = fresh_conn

        mgr.reconnect.side_effect = do_reconnect

        proxy = LibsqlConnectionProxy(mgr)
        proxy.execute("BEGIN;")
        row = proxy.execute("SELECT code FROM referrers WHERE code = ?", ("REF1",)).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["code"], "REF1")
        self.assertEqual(reconnect_saw_unlocked, [True])
        mgr.reconnect.assert_called_once()
        proxy.commit()
        proxy.close()

    def test_second_statement_in_tx_stream_lost_does_not_retry_partial_tx(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock
        mgr._conn = MagicMock()
        mgr._conn.execute.side_effect = [
            MagicMock(description=None, rowcount=0, lastrowid=None),  # BEGIN;
            MagicMock(description=None, rowcount=1, lastrowid=1),     # INSERT
            ValueError("Hrana: stream not found"),                    # UPDATE
        ]

        proxy = LibsqlConnectionProxy(mgr)
        proxy.execute("BEGIN;")
        proxy.execute("INSERT INTO orders VALUES (1)")
        with self.assertRaises(sqlite3.OperationalError):
            proxy.execute("UPDATE orders SET status = 'paid'")
        mgr.reconnect.assert_not_called()
        proxy.rollback()
        proxy.close()

    def test_force_sync_reconnects_on_invalid_state_and_retries_sync(self) -> None:
        mgr = LibsqlReplicaManager.__new__(LibsqlReplicaManager)
        mgr._sync_lock = threading.Lock()
        mgr._exec_lock = threading.Lock()
        mgr._ro_pool = __import__("queue").Queue(maxsize=4)
        mgr._sync_interval = 60.0
        mgr._last_sync_at = 0.0
        old_conn = MagicMock()
        old_conn.sync.side_effect = ValueError("connection has reached an invalid state, started with Txn")
        new_conn = MagicMock()
        mgr._conn = old_conn

        def fake_connect():
            mgr._conn = new_conn

        with patch.object(mgr, "_connect_replica", side_effect=fake_connect):
            mgr.force_sync(min_interval=0.0)

        old_conn.close.assert_called_once()
        new_conn.sync.assert_called_once()

    def test_executescript_rollback_failure_releases_lock_and_reconnects(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock
        mgr._conn = MagicMock()
        mgr._conn.execute.side_effect = RuntimeError("syntax error mid script")
        mgr._conn.rollback.side_effect = RuntimeError("Hrana: stream not found")
        reconnect_saw_unlocked = []

        def do_reconnect():
            acquired = mgr._exec_lock.acquire(blocking=False)
            reconnect_saw_unlocked.append(acquired)
            if acquired:
                mgr._exec_lock.release()

        mgr.reconnect.side_effect = do_reconnect

        proxy = LibsqlConnectionProxy(mgr)
        with self.assertRaises(sqlite3.OperationalError):
            proxy.executescript("CREATE TABLE a (id INT); BAD SQL")

        self.assertEqual(reconnect_saw_unlocked, [True])
        mgr.reconnect.assert_called_once()

    def test_close_after_failed_implicit_commit_triggers_rollback_and_reconnect(self) -> None:
        mgr = MagicMock()
        mgr._exec_lock = threading.Lock()
        mgr._lock = mgr._exec_lock
        mgr._conn = MagicMock()
        mgr._conn.commit.side_effect = RuntimeError("Hrana: stream not found")
        mgr._conn.rollback.side_effect = RuntimeError("invalid state, started with Txn")

        proxy = LibsqlConnectionProxy(mgr)
        proxy.execute("INSERT INTO orders (id) VALUES (1)")
        with self.assertRaises(sqlite3.OperationalError):
            proxy.close()

        self.assertTrue(proxy._closed)
        self.assertFalse(proxy._tx_lock_held)
        mgr.reconnect.assert_called_once()


if __name__ == "__main__":
    unittest.main()
