import base64
import json
import sqlite3
import unittest
from unittest.mock import patch, MagicMock
import zlib

import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "vpn-shop"))

from vpn_shop import openflux_manager


class TestOpenFluxManager(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(
            """
            CREATE TABLE profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                public_id TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'active',
                expires_at INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        self.conn.execute("INSERT INTO profiles (public_id) VALUES ('prf_test_user_1')")
        self.conn.execute("INSERT INTO profiles (public_id) VALUES ('prf_test_user_2')")
        self.conn.commit()

    def tearDown(self):
        self.conn.close()

    def test_build_openflux_stream_link_cupsonline(self):
        test_url = "https://interview.cups.online/live-coding/?room=12345678-1234-1234-1234-123456789abc"
        link = openflux_manager.build_openflux_stream_link(test_url, "nl")
        self.assertTrue(link.startswith("openflux://v1/"))

        # Decode link
        b64 = link[len("openflux://v1/"):]
        # Add padding if needed
        rem = len(b64) % 4
        if rem > 0:
            b64 += "=" * (4 - rem)
        raw_deflate = base64.urlsafe_b64decode(b64.encode("ascii"))
        decompressed = zlib.decompress(raw_deflate, -zlib.MAX_WBITS)
        payload = json.loads(decompressed.decode("utf-8"))

        self.assertEqual(payload["mode"], "stream")
        self.assertEqual(len(payload["transports"]), 1)
        self.assertEqual(payload["transports"][0]["type"], "cupsonline")
        self.assertEqual(payload["transports"][0]["url"], test_url)
        self.assertIn("Нидерланды", payload["name"])

    @patch("urllib.request.urlopen")
    def test_create_cups_room_scraping(self, mock_urlopen):
        mock_resp = MagicMock()
        mock_resp.read.return_value = (
            b'<html><head><meta name="test"></head><body>'
            b'<div data-room="{&quot;uuid&quot;: &quot;f4ef3561-97e3-4365-8323-1e4c40b35320&quot;, &quot;access_type&quot;: &quot;public&quot;}"></div>'
            b'</body></html>'
        )
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        room_uuid, room_url = openflux_manager.create_cups_room()
        self.assertEqual(room_uuid, "f4ef3561-97e3-4365-8323-1e4c40b35320")
        self.assertEqual(room_url, "https://interview.cups.online/live-coding/?room=f4ef3561-97e3-4365-8323-1e4c40b35320")

    @patch("vpn_shop.openflux_manager.start_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.stop_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.rename_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.create_cups_room")
    def test_slot_activation_and_handover(self, mock_create_room, mock_rename, mock_stop, mock_start):
        mock_create_room.side_effect = [
            ("uuid_nl_1", "https://interview.cups.online/live-coding/?room=uuid_nl_1"),
            ("uuid_pl_2", "https://interview.cups.online/live-coding/?room=uuid_pl_2"),
        ]

        # 1. Uninitialized
        slot = openflux_manager.get_or_create_openflux_slot(self.conn, "prf_test_user_1")
        self.assertEqual(slot["status"], "uninitialized")

        # 2. Activate
        with patch("vpn_shop.openflux_manager._is_node_reachable", return_value=True):
            slot = openflux_manager.activate_openflux_slot(self.conn, "prf_test_user_1")
        self.assertEqual(slot["status"], "active")
        self.assertIn("cups_uuid_nl_1", slot["active_doc_name"])
        self.assertIn("openflux-worker-prf_test_user_1", slot["active_container_name"])
        mock_start.assert_called()

        # 3. Two-phase migration: start switch to other server ('pl' legacy code normalizes to 'de')
        target_srv = "pl" if slot["active_server"] == "nl" else "nl"
        expected_srv = "de" if target_srv == "pl" else target_srv
        slot = openflux_manager.start_server_switch(self.conn, "prf_test_user_1", target_srv)
        self.assertEqual(slot["status"], "migrating")
        self.assertEqual(slot["pending_server"], expected_srv)
        self.assertIn("cups_uuid_pl_2", slot["pending_doc_name"])

        # 4. Confirm switch
        slot = openflux_manager.confirm_server_switch(self.conn, "prf_test_user_1", async_cleanup=False)
        self.assertEqual(slot["status"], "active")
        self.assertEqual(slot["active_server"], expected_srv)
        self.assertIsNone(slot["pending_server"])

    @patch("vpn_shop.openflux_manager.start_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.create_cups_room")
    @patch("vpn_shop.openflux_manager.is_cups_room_alive", return_value=False)
    def test_ensure_openflux_slot_healthy_heals_dead_room(self, mock_alive, mock_create_room, mock_start):
        mock_create_room.return_value = ("uuid_healed_99", "https://interview.cups.online/live-coding/?room=uuid_healed_99")
        openflux_manager.init_openflux_db(self.conn)
        self.conn.execute(
            """
            INSERT INTO openflux_slots (
                profile_public_id, slot_label, status, active_server,
                active_doc_name, active_doc_url, active_container_name,
                created_at, updated_at
            ) VALUES (
                'prf_test_user_2', 'Белые списки (OpenFlux)', 'active', 'de',
                'cups_dead_404', 'https://interview.cups.online/live-coding/?room=dead_404',
                'openflux-worker-prf_test_user_2', 1000, 1000
            )
            """
        )
        self.conn.commit()

        healed = openflux_manager.ensure_openflux_slot_healthy(self.conn, "prf_test_user_2")
        self.assertEqual(healed["status"], "active")
        self.assertEqual(healed["active_server"], "de")
        self.assertEqual(healed["active_doc_name"], "cups_uuid_healed_99")
        self.assertEqual(healed["active_doc_url"], "https://interview.cups.online/live-coding/?room=uuid_healed_99")
        mock_start.assert_called_once_with(
            "de",
            "openflux-worker-prf_test_user_2",
            "https://interview.cups.online/live-coding/?room=uuid_healed_99",
        )

    def test_concurrent_state_lazy_expiry_cas_single_stop_and_outbox_crash_recovery(self):
        import tempfile
        import threading
        import time

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "of_cas.db"
            c0 = sqlite3.connect(db_path)
            c0.row_factory = sqlite3.Row
            c0.execute(
                """
                CREATE TABLE profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    public_id TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL DEFAULT 'active',
                    expires_at INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            c0.execute("INSERT INTO profiles (public_id) VALUES ('prf_cas_1')")
            openflux_manager.init_openflux_db(c0)
            expired_at = int(time.time()) - (openflux_manager.MIGRATION_TIMEOUT_SECONDS + 120)
            c0.execute(
                """
                INSERT INTO openflux_slots (
                    profile_public_id, slot_label, status,
                    active_server, active_doc_name, active_doc_url, active_container_name,
                    pending_server, pending_doc_name, pending_doc_url, pending_container_name,
                    pending_started_at, created_at, updated_at
                ) VALUES (
                    'prf_cas_1', 'Белые списки (OpenFlux)', 'migrating',
                    'nl', 'cups_act_1', 'https://interview.cups.online/live-coding/?room=act_1', 'openflux-worker-prf_cas_1',
                    'de', 'cups_pend_1', 'https://interview.cups.online/live-coding/?room=pend_1', 'openflux-worker-prf_cas_1-pending',
                    ?, ?, ?
                )
                """,
                (expired_at, expired_at, expired_at),
            )
            c0.commit()
            c0.close()

            # A. 5 concurrent /state lazy expiry checks -> CAS ensures single stop_openflux_worker invocation
            stop_calls = []
            barrier = threading.Barrier(5)

            def mock_stop_ok(srv, cname):
                stop_calls.append((srv, cname))
                return True

            with patch("vpn_shop.openflux_manager.stop_openflux_worker", side_effect=mock_stop_ok):
                results = []
                errors = []

                def worker():
                    conn = sqlite3.connect(db_path, timeout=10.0)
                    conn.row_factory = sqlite3.Row
                    try:
                        barrier.wait(timeout=5.0)
                        won, slot = openflux_manager.cancel_expired_migration_if_due(conn, "prf_cas_1")
                        results.append((won, slot["status"], slot.get("active_server"), slot.get("pending_server")))
                    except Exception as exc:
                        errors.append(exc)
                    finally:
                        conn.close()

                threads = [threading.Thread(target=worker) for _ in range(5)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=10.0)

            self.assertEqual(errors, [])
            self.assertEqual(sum(1 for won, *_ in results if won), 1)
            self.assertTrue(all(st == "active" and act == "nl" and pend is None for _, st, act, pend in results))
            self.assertEqual(stop_calls, [("de", "openflux-worker-prf_cas_1-pending")])

            # B. Crash simulation: stop_openflux_worker fails once -> DB still flips to 'active' and outbox keeps item until watchdog retries
            c1 = sqlite3.connect(db_path)
            c1.row_factory = sqlite3.Row
            c1.execute(
                """
                UPDATE openflux_slots
                SET status = 'migrating',
                    pending_server = 'de',
                    pending_doc_name = 'cups_pend_2',
                    pending_doc_url = 'https://interview.cups.online/live-coding/?room=pend_2',
                    pending_container_name = 'openflux-worker-prf_cas_1-pending',
                    pending_started_at = ?
                WHERE profile_public_id = 'prf_cas_1'
                """,
                (expired_at,),
            )
            c1.commit()

            with patch("vpn_shop.openflux_manager.stop_openflux_worker", side_effect=RuntimeError("ssh timeout")):
                won2, slot2 = openflux_manager.cancel_expired_migration_if_due(c1, "prf_cas_1")
            self.assertTrue(won2)
            self.assertEqual(slot2["status"], "active")
            self.assertIsNone(slot2["pending_server"])
            out_rows = c1.execute("SELECT attempts, last_error FROM openflux_cleanup_queue").fetchall()
            self.assertEqual(len(out_rows), 1)
            self.assertEqual(out_rows[0]["attempts"], 1)

            # Now watchdog drains outbox cleanly once SSH recovers
            retry_calls = []
            with patch("vpn_shop.openflux_manager.stop_openflux_worker", side_effect=lambda s, c: retry_calls.append((s, c)) or True):
                openflux_manager.cleanup_expired_migrations(c1)
            self.assertEqual(retry_calls, [("de", "openflux-worker-prf_cas_1-pending")])
            self.assertEqual(c1.execute("SELECT COUNT(*) FROM openflux_cleanup_queue").fetchone()[0], 0)
            c1.close()

    def test_outbox_skips_superseded_live_container_and_bounds_attempts(self):
        import time

        openflux_manager.init_openflux_db(self.conn)
        now = int(time.time())
        self.conn.execute(
            """
            INSERT INTO openflux_slots (
                profile_public_id, slot_label, status,
                active_server, active_doc_name, active_doc_url, active_container_name,
                pending_server, pending_doc_name, pending_doc_url, pending_container_name,
                pending_started_at, created_at, updated_at
            ) VALUES (
                'prf_test_user_2', 'Белые списки (OpenFlux)', 'migrating',
                'nl', 'cups_act_2', 'https://interview.cups.online/live-coding/?room=act_2', 'openflux-worker-prf_test_user_2',
                'de', 'cups_pend_live', 'https://interview.cups.online/live-coding/?room=pend_live', 'openflux-worker-prf_test_user_2-pending',
                ?, ?, ?
            )
            """,
            (now, now, now),
        )
        # 1. Stale queued cleanup for exact same live pending container -> must be deleted WITHOUT calling stop
        self.conn.execute(
            """
            INSERT INTO openflux_cleanup_queue (
                profile_public_id, server_code, container_name, doc_name, created_at, attempts
            ) VALUES ('prf_test_user_2', 'de', 'openflux-worker-prf_test_user_2-pending', 'cups_old', ?, 1)
            """,
            (now - 60,),
        )
        # 2. Exhausted retry row (attempts = 10) -> must NOT trigger stop on unreachable server
        self.conn.execute(
            """
            INSERT INTO openflux_cleanup_queue (
                profile_public_id, server_code, container_name, doc_name, created_at, attempts
            ) VALUES ('prf_test_user_1', 'de', 'openflux-worker-prf_test_user_1-pending', 'cups_dead', ?, 10)
            """,
            (now - 600,),
        )
        self.conn.commit()

        stop_calls = []
        with patch("vpn_shop.openflux_manager.stop_openflux_worker", side_effect=lambda s, c: stop_calls.append((s, c)) or True):
            openflux_manager.process_pending_openflux_cleanups(self.conn)

        self.assertEqual(stop_calls, [])
        # Superseded row deleted, exhausted row preserved at attempts=10
        remaining = self.conn.execute("SELECT profile_public_id, attempts FROM openflux_cleanup_queue").fetchall()
        self.assertEqual([(r["profile_public_id"], r["attempts"]) for r in remaining], [("prf_test_user_1", 10)])

    def test_confirm_vs_cancel_cas_unique_container_legacy_doc_and_whitespace_watchdog(self):
        import time

        openflux_manager.init_openflux_db(self.conn)
        now = int(time.time())
        expired_at = now - (openflux_manager.MIGRATION_TIMEOUT_SECONDS + 30)

        # 1. Start switch uses generation-unique pending container and preserves legacy doc cleanup in outbox
        self.conn.execute(
            """
            INSERT INTO openflux_slots (
                profile_public_id, slot_label, status,
                active_server, active_doc_name, active_doc_url, active_container_name,
                created_at, updated_at
            ) VALUES (
                'prf_test_user_1', 'Белые списки (OpenFlux)', 'active',
                'nl', 'cups_act_race', 'https://interview.cups.online/live-coding/?room=act_race', 'openflux-worker-prf_test_user_1',
                ?, ?
            )
            """,
            (now - 500, now - 500),
        )
        # Existing pending legacy doc cleanup for 'de' from an earlier failure
        self.conn.execute(
            """
            INSERT INTO openflux_cleanup_queue (
                profile_public_id, server_code, container_name, doc_name, created_at, attempts
            ) VALUES ('prf_test_user_1', 'de', 'openflux-worker-prf_test_user_1-pending', 'legacy_old.docx', ?, 1)
            """,
            (now - 100,),
        )
        self.conn.commit()

        with patch("vpn_shop.openflux_manager.create_cups_room", return_value=("11111111-2222-3333-4444-555555555555", "https://interview.cups.online/live-coding/?room=11111111-2222-3333-4444-555555555555")), \
             patch("vpn_shop.openflux_manager.start_openflux_worker", return_value=True):
            sw = openflux_manager.start_server_switch(self.conn, "prf_test_user_1", "de")
        self.assertEqual(sw["status"], "migrating")
        self.assertIn("-pend-", sw["pending_container_name"])

        # Legacy doc outbox entry was NOT deleted by start_server_switch, and draining outbox deletes legacy doc without stopping new worker!
        stopped = []
        deleted_docs = []
        with patch("vpn_shop.openflux_manager.stop_openflux_worker", side_effect=lambda s, c: stopped.append((s, c)) or True), \
             patch("vpn_shop.openflux_manager.rclone_delete_user_doc", side_effect=lambda d: deleted_docs.append(d) or True):
            openflux_manager.process_pending_openflux_cleanups(self.conn)
        self.assertEqual(deleted_docs, ["legacy_old.docx"])
        self.assertNotIn(("de", sw["pending_container_name"]), stopped)
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM openflux_cleanup_queue").fetchone()[0], 0)

        # 2. Confirm after cancel returns cancelled slot cleanly without resurrecting stopped pending worker
        with patch("vpn_shop.openflux_manager.stop_openflux_worker", return_value=True):
            openflux_manager.cancel_server_switch(self.conn, "prf_test_user_1")
        post_cancel = openflux_manager.confirm_server_switch(self.conn, "prf_test_user_1", async_cleanup=False)
        self.assertEqual(post_cancel["active_server"], "nl")
        self.assertIsNone(post_cancel["pending_server"])

        # 3. Cancel after confirm does NOT stop newly promoted server
        with patch("vpn_shop.openflux_manager.create_cups_room", return_value=("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "https://interview.cups.online/live-coding/?room=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")), \
             patch("vpn_shop.openflux_manager.start_openflux_worker", return_value=True):
            openflux_manager.start_server_switch(self.conn, "prf_test_user_1", "de")
        with patch("vpn_shop.openflux_manager.stop_openflux_worker", return_value=True), \
             patch("vpn_shop.openflux_manager.rename_openflux_worker", return_value=True):
            confirmed = openflux_manager.confirm_server_switch(self.conn, "prf_test_user_1", async_cleanup=False)
        self.assertEqual(confirmed["active_server"], "de")

        with patch("vpn_shop.openflux_manager.stop_openflux_worker") as mock_stop_after_confirm:
            won_late, _ = openflux_manager.cancel_expired_migration_if_due(self.conn, "prf_test_user_1")
        self.assertFalse(won_late)
        mock_stop_after_confirm.assert_not_called()

        # 4. Watchdog catches whitespace-only malformed migrating rows (Finding #8)
        self.conn.execute(
            """
            INSERT INTO openflux_slots (
                profile_public_id, slot_label, status,
                active_server, active_doc_name, active_doc_url, active_container_name,
                pending_server, pending_doc_name, pending_doc_url, pending_container_name,
                pending_started_at, created_at, updated_at
            ) VALUES (
                'prf_test_user_2', 'Белые списки (OpenFlux)', 'migrating',
                'nl', 'cups_act_ws', 'https://interview.cups.online/live-coding/?room=act_ws', 'openflux-worker-prf_test_user_2',
                '   ', 'cups_ws', '   ', NULL,
                ?, ?, ?
            )
            """,
            (now + 999, expired_at, expired_at),
        )
        self.conn.commit()
        cleaned = openflux_manager.cleanup_expired_migrations(self.conn)
        self.assertEqual(cleaned, 1)
        repaired = openflux_manager.get_or_create_openflux_slot(self.conn, "prf_test_user_2")
        self.assertEqual(repaired["status"], "active")
        self.assertEqual(repaired["active_server"], "nl")

    def test_overlapping_start_switch_orphan_cleanup_and_concurrent_outbox_claim_cas(self):
        import tempfile
        import threading
        import time

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "of_overlap.db"
            c0 = sqlite3.connect(db_path)
            c0.row_factory = sqlite3.Row
            c0.execute(
                """
                CREATE TABLE profiles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    public_id TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL DEFAULT 'active',
                    expires_at INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            c0.execute("INSERT INTO profiles (public_id) VALUES ('prf_race_1')")
            c0.execute(
                """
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
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                """
            )
            openflux_manager.init_openflux_db(c0)
            now = int(time.time())
            c0.execute(
                """
                INSERT INTO openflux_slots (
                    profile_public_id, slot_label, status,
                    active_server, active_doc_name, active_doc_url, active_container_name,
                    created_at, updated_at
                ) VALUES (
                    'prf_race_1', 'Белые списки (OpenFlux)', 'active',
                    'nl', 'cups_act_r1', 'https://interview.cups.online/live-coding/?room=act_r1', 'openflux-worker-prf_race_1',
                    ?, ?
                )
                """,
                (now - 100, now - 100),
            )
            c0.commit()

            # 1. Overlapping start_server_switch: during slow start_openflux_worker, another request commits first
            stopped_orphans = []

            def racing_start(srv, cname, url):
                c_win = sqlite3.connect(db_path)
                c_win.execute(
                    """
                    UPDATE openflux_slots
                    SET status = 'migrating',
                        pending_server = 'de',
                        pending_doc_name = 'cups_winner_99',
                        pending_doc_url = 'https://interview.cups.online/live-coding/?room=winner_99',
                        pending_container_name = 'openflux-worker-prf_race_1-pend-win',
                        pending_started_at = ?
                    WHERE profile_public_id = 'prf_race_1'
                    """,
                    (now,),
                )
                c_win.commit()
                c_win.close()
                return True

            with patch("vpn_shop.openflux_manager.create_cups_room", return_value=("bbbbbbbb-1111-2222-3333-444444444444", "https://interview.cups.online/live-coding/?room=bbbbbbbb-1111-2222-3333-444444444444")), \
                 patch("vpn_shop.openflux_manager.start_openflux_worker", side_effect=racing_start), \
                 patch("vpn_shop.openflux_manager.stop_openflux_worker", side_effect=lambda s, cn: stopped_orphans.append((s, cn)) or True):
                res_loser = openflux_manager.start_server_switch(c0, "prf_race_1", "de")

            self.assertEqual(res_loser["pending_container_name"], "openflux-worker-prf_race_1-pend-win")
            self.assertEqual(len(stopped_orphans), 1)
            self.assertNotEqual(stopped_orphans[0][1], "openflux-worker-prf_race_1-pend-win")
            self.assertIn("-pend-", stopped_orphans[0][1])

            # 2. run_cleanup_now=False transitions slot to 'active' immediately without invoking stop_openflux_worker
            c0.execute(
                "UPDATE openflux_slots SET pending_started_at = ? WHERE profile_public_id = 'prf_race_1'",
                (now - (openflux_manager.MIGRATION_TIMEOUT_SECONDS + 10),),
            )
            c0.commit()
            with patch("vpn_shop.openflux_manager.stop_openflux_worker") as spy_stop_lazy:
                won_fast, slot_fast = openflux_manager.cancel_expired_migration_if_due(c0, "prf_race_1", run_cleanup_now=False)
            self.assertTrue(won_fast)
            self.assertEqual(slot_fast["status"], "active")
            spy_stop_lazy.assert_not_called()
            self.assertEqual(c0.execute("SELECT COUNT(*) FROM openflux_cleanup_queue").fetchone()[0], 1)

            # 3. Two concurrent watchdogs claim a queued row at attempts=9 -> only ONE executes stop & caps at attempts=10
            c0.execute("UPDATE openflux_cleanup_queue SET attempts = 9")
            c0.commit()
            c0.close()

            barrier = threading.Barrier(2)
            ssh_calls = []

            def fail_ssh(srv, cn):
                ssh_calls.append((srv, cn))
                return False

            def watchdog_worker():
                conn = sqlite3.connect(db_path, timeout=10.0)
                conn.row_factory = sqlite3.Row
                try:
                    barrier.wait(timeout=5.0)
                    openflux_manager.process_pending_openflux_cleanups(conn, max_attempts=10)
                finally:
                    conn.close()

            with patch("vpn_shop.openflux_manager.stop_openflux_worker", side_effect=fail_ssh):
                t_a = threading.Thread(target=watchdog_worker)
                t_b = threading.Thread(target=watchdog_worker)
                t_a.start()
                t_b.start()
                t_a.join(timeout=10.0)
                t_b.join(timeout=10.0)

            self.assertEqual(len(ssh_calls), 1, "CAS claim must prevent duplicate concurrent retries")
            c_check = sqlite3.connect(db_path)
            attempts_val = c_check.execute("SELECT attempts FROM openflux_cleanup_queue").fetchone()[0]
            c_check.close()
            self.assertEqual(attempts_val, 10)

    def test_create_cups_room_captures_session_cookie_and_passes_to_worker(self):
        import io
        import tempfile
        import os
        from http.client import HTTPMessage

        with tempfile.TemporaryDirectory() as td, \
             patch.dict(os.environ, {"OPENFLUX_COOKIES_DIR": td}):
            openflux_manager._room_cookies.clear()
            hdrs = HTTPMessage()
            hdrs.add_header("Set-Cookie", "csrftoken=abc123; Path=/; Secure")
            hdrs.add_header("Set-Cookie", "sessionid=s3ss10n_t0k3n_xyz; HttpOnly; Path=/; Secure")
            mock_resp = MagicMock()
            mock_resp.headers = hdrs
            mock_resp.read.return_value = (
                b'<html><body><div data-room="{&quot;uuid&quot;: &quot;11111111-2222-3333-4444-555555555555&quot;}"></div></body></html>'
            )

            with patch("urllib.request.urlopen") as mock_urlopen:
                mock_urlopen.return_value.__enter__.return_value = mock_resp
                room_uuid, room_url = openflux_manager.create_cups_room()

            self.assertEqual(room_uuid, "11111111-2222-3333-4444-555555555555")
            self.assertEqual(openflux_manager.get_cups_room_cookie(room_url), "s3ss10n_t0k3n_xyz")
            # Also survives in-memory cache clear via disk persistence
            openflux_manager._room_cookies.clear()
            self.assertEqual(openflux_manager.get_cups_room_cookie(room_uuid), "s3ss10n_t0k3n_xyz")

            with patch("vpn_shop.openflux_manager.run_node_command", return_value=(0, "cid123", "")) as mock_run:
                ok = openflux_manager.start_openflux_worker("nl", "openflux-worker-test", room_url)
            self.assertTrue(ok)
            called_cmd = mock_run.call_args[0][1]
            self.assertIn("-e CUPS_SESSION_ID=s3ss10n_t0k3n_xyz", called_cmd)

    def test_is_cups_room_alive_handles_403_404_and_html_validation(self):
        import io
        import urllib.error

        openflux_manager._room_health_cache.clear()
        openflux_manager._room_cookies.clear()
        room_uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
        room_url = f"https://interview.cups.online/live-coding/?room={room_uuid}"
        openflux_manager._room_cookies[room_uuid] = "cookie_val_999"

        with patch("vpn_shop.openflux_manager.get_server_ip", return_value="198.51.100.10"):
            # 1. HTTP 403 -> False
            err_403 = urllib.error.HTTPError(room_url, 403, "Forbidden", {}, io.BytesIO(b"Forbidden"))
            with patch("urllib.request.urlopen", side_effect=err_403) as mock_open:
                self.assertFalse(openflux_manager.is_cups_room_alive(room_url))
                sent_req = mock_open.call_args[0][0]
                self.assertEqual(sent_req.get_header("Cookie"), "sessionid=cookie_val_999")

            openflux_manager._room_health_cache.clear()
            # 2. HTTP 404 -> False
            err_404 = urllib.error.HTTPError(room_url, 404, "Not Found", {}, io.BytesIO(b""))
            with patch("urllib.request.urlopen", side_effect=err_404):
                self.assertFalse(openflux_manager.is_cups_room_alive(room_url))

            openflux_manager._room_health_cache.clear()
            # 3. HTTP 200 but missing data-room/data-user -> False
            bad_resp = MagicMock()
            bad_resp.status = 200
            bad_resp.read.return_value = b"<html><body>Closed room</body></html>"
            with patch("urllib.request.urlopen") as mock_open:
                mock_open.return_value.__enter__.return_value = bad_resp
                self.assertFalse(openflux_manager.is_cups_room_alive(room_url))

            openflux_manager._room_health_cache.clear()
            # 4. HTTP 200 but wrong room UUID -> False
            mismatch_resp = MagicMock()
            mismatch_resp.status = 200
            mismatch_resp.read.return_value = (
                b'<html><div data-room="{&quot;uuid&quot;: &quot;00000000-0000-0000-0000-000000000000&quot;}" '
                b'data-user="{&quot;uuid&quot;: &quot;99999999-1111-2222-3333-444444444444&quot;}"></div></html>'
            )
            with patch("urllib.request.urlopen") as mock_open:
                mock_open.return_value.__enter__.return_value = mismatch_resp
                self.assertFalse(openflux_manager.is_cups_room_alive(room_url))

            openflux_manager._room_health_cache.clear()
            # 5. HTTP 200 with matching data-room and data-user -> True
            good_resp = MagicMock()
            good_resp.status = 200
            good_resp.read.return_value = (
                b'<html><div data-room="{&quot;uuid&quot;: &quot;aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee&quot;}" '
                b'data-user="{&quot;uuid&quot;: &quot;99999999-1111-2222-3333-444444444444&quot;}"></div></html>'
            )
            with patch("urllib.request.urlopen") as mock_open:
                mock_open.return_value.__enter__.return_value = good_resp
                self.assertTrue(openflux_manager.is_cups_room_alive(room_url))

    def test_is_openflux_worker_running_detects_403_loop_in_logs(self):
        openflux_manager._worker_health_cache.clear()
        with patch("vpn_shop.openflux_manager.get_server_ip", return_value="198.51.100.10"):
            # 1. Container running=true, but logs show repeated 403 / connect failed -> False
            fail_out = "\n".join([
                "true",
                "GET room status 403",
                "connect failed",
                "GET room status 403",
                "connect failed",
            ])
            with patch("vpn_shop.openflux_manager.run_node_command", return_value=(0, fail_out, "")):
                self.assertFalse(openflux_manager.is_openflux_worker_running("nl", "openflux-worker-prf_test"))

            openflux_manager._worker_health_cache.clear()
            # 2. Container running=true and healthy after earlier error -> True
            ok_out = "\n".join([
                "true",
                "GET room status 403",
                "connect failed",
                "joined room 1234 as abcd",
                "cupsonline exit ready; serving up to 900s",
            ])
            with patch("vpn_shop.openflux_manager.run_node_command", return_value=(0, ok_out, "")):
                self.assertTrue(openflux_manager.is_openflux_worker_running("nl", "openflux-worker-prf_test"))

    def test_room_created_at_migration_backfill_and_metadata_thresholds(self):
        # Simulate legacy DB table without room_created_at column
        legacy_conn = sqlite3.connect(":memory:")
        legacy_conn.row_factory = sqlite3.Row
        legacy_conn.execute(
            """
            CREATE TABLE profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                public_id TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'active',
                expires_at INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        legacy_conn.execute("INSERT INTO profiles (public_id) VALUES ('prf_legacy_active')")
        legacy_conn.execute("INSERT INTO profiles (public_id) VALUES ('prf_legacy_uninit')")
        legacy_conn.execute(
            """
            CREATE TABLE openflux_slots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                profile_public_id TEXT NOT NULL UNIQUE,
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
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            """
        )
        legacy_conn.execute(
            """
            CREATE TABLE openflux_cleanup_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                server TEXT NOT NULL,
                container_name TEXT NOT NULL,
                doc_name TEXT DEFAULT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at INTEGER NOT NULL,
                last_error TEXT DEFAULT NULL,
                created_at INTEGER NOT NULL
            );
            """
        )
        now = 1_780_000_000
        legacy_conn.execute(
            """
            INSERT INTO openflux_slots (
                profile_public_id, status, active_server, active_doc_name, active_doc_url,
                active_container_name, created_at, updated_at
            ) VALUES (
                'prf_legacy_active', 'active', 'nl', 'cups_abc',
                'https://interview.cups.online/live-coding/?room=abc',
                'openflux-worker-prf_legacy_active', ?, ?
            )
            """,
            (now - 15 * 86400, now - 11 * 86400),
        )
        legacy_conn.execute(
            """
            INSERT INTO openflux_slots (
                profile_public_id, status, created_at, updated_at
            ) VALUES ('prf_legacy_uninit', 'uninitialized', ?, ?)
            """,
            (now - 5 * 86400, now - 5 * 86400),
        )
        legacy_conn.commit()

        # Run schema migration
        openflux_manager.init_openflux_db(legacy_conn)
        cols = {
            r[1] for r in legacy_conn.execute("PRAGMA table_info(openflux_slots)").fetchall()
        }
        self.assertIn("room_created_at", cols)

        active_row = legacy_conn.execute(
            "SELECT * FROM openflux_slots WHERE profile_public_id = 'prf_legacy_active'"
        ).fetchone()
        uninit_row = legacy_conn.execute(
            "SELECT * FROM openflux_slots WHERE profile_public_id = 'prf_legacy_uninit'"
        ).fetchone()
        self.assertEqual(active_row["room_created_at"], now - 11 * 86400)
        self.assertIsNone(uninit_row["room_created_at"])

        # Metadata threshold checks
        meta_uninit = openflux_manager.get_room_age_metadata(dict(uninit_row), now_ts=now)
        self.assertIsNone(meta_uninit["room_created_at"])
        self.assertIsNone(meta_uninit["room_age_days"])
        self.assertEqual(meta_uninit["room_refresh_level"], "ok")
        self.assertFalse(meta_uninit["room_refresh_recommended"])
        self.assertEqual(meta_uninit["room_ttl_days"], openflux_manager.CUPS_ROOM_APPROX_TTL_DAYS)

        for age_days, exp_level, exp_rec in [
            (0, "ok", False),
            (9, "ok", False),
            (10, "warn", True),
            (12, "warn", True),
            (13, "urgent", True),
            (20, "urgent", True),
        ]:
            meta = openflux_manager.get_room_age_metadata(
                {"status": "active", "room_created_at": now - age_days * 86400},
                now_ts=now,
            )
            self.assertEqual(meta["room_age_days"], age_days)
            self.assertEqual(meta["room_refresh_level"], exp_level)
            self.assertEqual(meta["room_refresh_recommended"], exp_rec)
        legacy_conn.close()

    @patch("vpn_shop.openflux_manager.rename_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.stop_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.start_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.create_cups_room")
    def test_same_server_handover_updates_room_created_at(
        self, mock_create_room, mock_start, mock_stop, mock_rename
    ):
        mock_create_room.side_effect = [
            ("uuid_nl_old", "https://interview.cups.online/live-coding/?room=uuid_nl_old"),
            ("uuid_nl_new", "https://interview.cups.online/live-coding/?room=uuid_nl_new"),
        ]
        openflux_manager.get_or_create_openflux_slot(self.conn, "prf_test_user_1")
        with patch("vpn_shop.openflux_manager._is_node_reachable", return_value=True), \
             patch("vpn_shop.openflux_manager.time.time", return_value=1_780_000_000):
            activated = openflux_manager.activate_openflux_slot(
                self.conn, "prf_test_user_1", preferred_server="nl"
            )
        self.assertEqual(activated["room_created_at"], 1_780_000_000)

        with patch("vpn_shop.openflux_manager._is_node_reachable", return_value=True), \
             patch("vpn_shop.openflux_manager.time.time", return_value=1_780_864_000):
            migrating = openflux_manager.start_server_switch(self.conn, "prf_test_user_1", "nl")
        self.assertEqual(migrating["status"], "migrating")
        self.assertEqual(migrating["active_server"], "nl")
        self.assertEqual(migrating["pending_server"], "nl")
        self.assertEqual(migrating["room_created_at"], 1_780_000_000)  # unchanged until confirm
        self.assertEqual(migrating["pending_started_at"], 1_780_864_000)
        self.assertNotEqual(migrating["pending_container_name"], migrating["active_container_name"])

        with patch("vpn_shop.openflux_manager.time.time", return_value=1_780_864_120):
            confirmed = openflux_manager.confirm_server_switch(
                self.conn, "prf_test_user_1", async_cleanup=False
            )
        self.assertEqual(confirmed["status"], "active")
        self.assertEqual(confirmed["active_server"], "nl")
        self.assertEqual(confirmed["active_doc_url"], "https://interview.cups.online/live-coding/?room=uuid_nl_new")
        self.assertEqual(confirmed["active_container_name"], "openflux-worker-prf_test_user_1")
        # Confirmed room age counts from when pending room was actually created
        self.assertEqual(confirmed["room_created_at"], 1_780_864_000)
        mock_stop.assert_called_once_with("nl", "openflux-worker-prf_test_user_1")
        mock_rename.assert_called_once_with(
            "nl", migrating["pending_container_name"], "openflux-worker-prf_test_user_1"
        )

    @patch("vpn_shop.openflux_manager.start_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.stop_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.create_cups_room")
    def test_room_created_at_preserved_on_pl_norm_updated_on_recreate_and_cleared_on_expiry(
        self, mock_create_room, mock_stop, mock_start
    ):
        openflux_manager.init_openflux_db(self.conn)
        old_ts = 1_779_000_000
        # 1. Passive pl->de normalization must NOT reset room_created_at
        self.conn.execute(
            """
            INSERT INTO openflux_slots (
                profile_public_id, status, active_server, active_doc_name, active_doc_url,
                active_container_name, room_created_at, created_at, updated_at
            ) VALUES (
                'prf_test_user_1', 'active', 'pl', 'cups_old',
                'https://interview.cups.online/live-coding/?room=old_alive',
                'openflux-worker-prf_test_user_1', ?, ?, ?
            )
            """,
            (old_ts, old_ts, old_ts),
        )
        self.conn.commit()
        with patch("vpn_shop.openflux_manager.is_cups_room_alive", return_value=True), \
             patch("vpn_shop.openflux_manager.is_openflux_worker_running", return_value=True):
            slot = openflux_manager.ensure_openflux_slot_healthy(self.conn, "prf_test_user_1")
        self.assertEqual(slot["active_server"], "de")
        self.assertEqual(slot["room_created_at"], old_ts)

        # 2. Dead cups room recreation MUST update room_created_at
        mock_create_room.return_value = (
            "recreated_uuid",
            "https://interview.cups.online/live-coding/?room=recreated_uuid",
        )
        with patch("vpn_shop.openflux_manager.is_cups_room_alive", return_value=False), \
             patch("vpn_shop.openflux_manager.is_openflux_worker_running", return_value=True), \
             patch("vpn_shop.openflux_manager._is_node_reachable", return_value=True), \
             patch("vpn_shop.openflux_manager.time.time", return_value=1_780_500_000):
            recreated = openflux_manager.ensure_openflux_slot_healthy(self.conn, "prf_test_user_1")
        self.assertEqual(recreated["room_created_at"], 1_780_500_000)

        # 3. heal_all_active_slots resets expired slot to uninitialized and clears room_created_at
        self.conn.execute(
            "UPDATE profiles SET status = 'expired' WHERE public_id = 'prf_test_user_1'"
        )
        self.conn.commit()
        healed = openflux_manager.heal_all_active_slots(self.conn)
        self.assertEqual(healed, 0)
        mock_stop.assert_called_with("de", "openflux-worker-prf_test_user_1")
        expired_slot = self.conn.execute(
            "SELECT * FROM openflux_slots WHERE profile_public_id = 'prf_test_user_1'"
        ).fetchone()
        self.assertEqual(expired_slot["status"], "uninitialized")
        self.assertIsNone(expired_slot["room_created_at"])


    @patch("vpn_shop.openflux_manager.start_openflux_worker", return_value=True)
    @patch("vpn_shop.openflux_manager.create_cups_room")
    def test_concurrent_activation_serializes_single_room_and_least_loaded_counts_migrating(
        self,
        mock_create_room,
        mock_start,
    ) -> None:
        import tempfile
        import threading
        import time
        from vpn_shop.store import Store

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "concurrent_act.db"
            store = Store(db_path)
            store.init()
            c_setup = store.connect()
            try:
                cols = {
                    str(r[1])
                    for r in c_setup.execute("PRAGMA table_info(openflux_slots)").fetchall()
                }
                self.assertIn("room_created_at", cols)
                openflux_manager.init_openflux_db(c_setup)
                now = int(time.time())
                for pid, email in (("prf_migr_1", "migr1@example.com"), ("prf_race_act_1", "race1@example.com")):
                    c_setup.execute(
                        """
                        INSERT INTO profiles (
                            public_id, xui_inbound_id, transport, profile_mode, xui_email, xui_client_id,
                            status, created_at, expires_at
                        ) VALUES (?, 1, 'vless', 'standard', ?, ?, 'active', ?, ?)
                        """,
                        (pid, email, f"cid-{pid}", now, now + 86400 * 30),
                    )
                # Place one migrating slot on NL (0 on DE) -> choose_least_loaded_server must pick DE.
                c_setup.execute(
                    """
                    INSERT INTO openflux_slots (
                        profile_public_id, status, active_server, active_doc_name, active_doc_url,
                        active_container_name, pending_server, pending_doc_name, pending_doc_url,
                        pending_container_name, pending_started_at, room_created_at, created_at, updated_at
                    ) VALUES (?, 'migrating', 'nl', 'cups_nl1', 'https://interview.cups.online/live-coding/?room=nl1',
                              'openflux-worker-migr1', 'nl', 'cups_nl2', 'https://interview.cups.online/live-coding/?room=nl2',
                              'openflux-worker-migr1-pend', ?, ?, ?, ?)
                    """,
                    ("prf_migr_1", now, now, now, now),
                )
                c_setup.commit()
                self.assertEqual(openflux_manager.choose_least_loaded_server(c_setup), "de")
                # room_created_at = 0 falls back cleanly to updated_at/created_at
                meta_fallback = openflux_manager.get_room_age_metadata(
                    {"status": "active", "room_created_at": 0, "updated_at": now - (11 * 86400), "created_at": now - (11 * 86400)}
                )
                self.assertGreaterEqual(meta_fallback["room_age_days"], 11)
                self.assertEqual(meta_fallback["room_refresh_level"], "warn")
            finally:
                c_setup.close()

            counter = {"n": 0}
            counter_lock = threading.Lock()

            def _slow_room():
                time.sleep(0.05)
                with counter_lock:
                    counter["n"] += 1
                    idx = counter["n"]
                uid = f"cccccccc-1111-2222-3333-00000000000{idx}"
                return uid, f"https://interview.cups.online/live-coding/?room={uid}"

            mock_create_room.side_effect = _slow_room

            barrier = threading.Barrier(2)
            results: list[dict] = []
            errors: list[Exception] = []

            def _worker():
                conn = store.connect()
                try:
                    barrier.wait(timeout=5)
                    results.append(openflux_manager.activate_openflux_slot(conn, "prf_race_act_1", preferred_server=None))
                except Exception as exc:
                    errors.append(exc)
                finally:
                    conn.close()

            t1 = threading.Thread(target=_worker)
            t2 = threading.Thread(target=_worker)
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)

            self.assertEqual(errors, [])
            self.assertEqual(len(results), 2)
            self.assertEqual(mock_create_room.call_count, 1)
            self.assertEqual(mock_start.call_count, 1)
            self.assertEqual(results[0]["active_doc_url"], results[1]["active_doc_url"])
            self.assertEqual(results[0]["active_server"], "de")
            self.assertEqual(results[1]["active_server"], "de")
            self.assertEqual(results[0]["active_container_name"], "openflux-worker-prf_race_act_1")

    def test_create_cups_room_falls_back_to_de_on_403_and_persists_cookie(self):
        import io
        import json
        import os
        import tempfile
        import urllib.error

        with tempfile.TemporaryDirectory() as td, \
             patch.dict(os.environ, {"OPENFLUX_COOKIES_DIR": td}):
            openflux_manager._room_cookies.clear()
            openflux_manager._room_health_cache.clear()
            err_403 = urllib.error.HTTPError(
                "https://interview.cups.online/live-coding/", 403, "Forbidden", {}, io.BytesIO(b"Forbidden")
            )

            def _fake_ip(srv: str) -> str:
                return {"nl": "198.51.100.11", "de": "198.51.100.12", "fi": "198.51.100.13"}.get(srv, "198.51.100.11")

            de_payload = json.dumps({
                "room_uuid": "dddddddd-1111-2222-3333-444444444444",
                "session_id": "de_cookie_777",
            })
            with patch("vpn_shop.openflux_manager.get_server_ip", side_effect=_fake_ip), \
                 patch("vpn_shop.awg_manager.get_current_node_code", return_value="nl"), \
                 patch("urllib.request.urlopen", side_effect=err_403), \
                 patch("vpn_shop.openflux_manager.run_node_command", return_value=(0, de_payload, "")) as mock_run:
                room_uuid, room_url = openflux_manager.create_cups_room()

            self.assertEqual(room_uuid, "dddddddd-1111-2222-3333-444444444444")
            self.assertEqual(room_url, "https://interview.cups.online/live-coding/?room=dddddddd-1111-2222-3333-444444444444")
            self.assertEqual(mock_run.call_args[0][0], "de")
            self.assertEqual(openflux_manager.get_cups_room_cookie(room_url), "de_cookie_777")

    def test_is_cups_room_alive_delegates_to_de_on_local_403(self):
        import io
        import json
        import os
        import tempfile
        import urllib.error

        room_uuid = "eeeeeeee-1111-2222-3333-444444444444"
        room_url = f"https://interview.cups.online/live-coding/?room={room_uuid}"

        def _fake_ip(srv: str) -> str:
            return {"nl": "198.51.100.11", "de": "198.51.100.12", "fi": "198.51.100.13"}.get(srv, "198.51.100.11")

        with tempfile.TemporaryDirectory() as td, \
             patch.dict(os.environ, {"OPENFLUX_COOKIES_DIR": td}):
            openflux_manager._room_cookies.clear()
            openflux_manager._room_health_cache.clear()
            err_403 = urllib.error.HTTPError(room_url, 403, "Forbidden", {}, io.BytesIO(b"Forbidden"))

            with patch("vpn_shop.openflux_manager.get_server_ip", side_effect=_fake_ip), \
                 patch("vpn_shop.awg_manager.get_current_node_code", return_value="nl"), \
                 patch("urllib.request.urlopen", side_effect=err_403), \
                 patch(
                     "vpn_shop.openflux_manager.run_node_command",
                     return_value=(0, json.dumps({"alive": True, "session_id": "recovered_sid_888"}), ""),
                 ) as mock_run:
                self.assertTrue(openflux_manager.is_cups_room_alive(room_url))
            self.assertEqual(mock_run.call_args[0][0], "de")
            self.assertEqual(openflux_manager.get_cups_room_cookie(room_url), "recovered_sid_888")

            openflux_manager._room_health_cache.clear()
            with patch("vpn_shop.openflux_manager.get_server_ip", side_effect=_fake_ip), \
                 patch("vpn_shop.awg_manager.get_current_node_code", return_value="nl"), \
                 patch("urllib.request.urlopen", side_effect=err_403), \
                 patch(
                     "vpn_shop.openflux_manager.run_node_command",
                     return_value=(0, json.dumps({"alive": False, "session_id": ""}), ""),
                 ):
                self.assertFalse(openflux_manager.is_cups_room_alive(room_url))

    def test_start_openflux_worker_writes_cookie_file_and_passes_env(self):
        room_uuid = "ffffffff-1111-2222-3333-444444444444"
        room_url = f"https://interview.cups.online/live-coding/?room={room_uuid}"
        openflux_manager._room_cookies[room_uuid] = "sync_cookie_555"
        try:
            with patch("vpn_shop.openflux_manager.run_node_command", return_value=(0, "cid_ok", "")) as mock_run:
                ok = openflux_manager.start_openflux_worker("nl", "openflux-worker-sync", room_url)
            self.assertTrue(ok)
            called_cmd = mock_run.call_args[0][1]
            self.assertIn("-e CUPS_SESSION_ID=sync_cookie_555", called_cmd)
            self.assertIn(f"/opt/openflux/cookies/{room_uuid}.cookie", called_cmd)
        finally:
            openflux_manager._room_cookies.pop(room_uuid, None)


if __name__ == "__main__":
    unittest.main()
