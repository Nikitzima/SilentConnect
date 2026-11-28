from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vpn_shop.bridge import _is_approved_email_url
from vpn_shop.security import decrypt_wg_secret, encrypt_wg_secret
from vpn_shop.store import Store


class SecurityAuditFixesTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "test.db"
        self.store = Store(self.db_path)
        self.store.init()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_admin_scope_has_no_hardcoded_fallback_id(self) -> None:
        with mock.patch.dict(os.environ, {"ADMIN_TG_IDS": ""}, clear=False):
            self.assertEqual(self.store.list_chat_ids_by_scope("admin"), [])

    def test_unlimited_promo_code_max_uses_zero_works(self) -> None:
        code, promo = self.store.create_promo_code(
            transport="tcp",
            duration_days=30,
            discount_percent=20,
            profile_mode="anonymous",
            max_uses=0,
        )
        self.assertTrue(Store.is_promo_valid(promo))
        found = self.store.find_valid_promo(code)
        self.assertIsNotNone(found)
        consumed1 = self.store.consume_promo_code(code)
        consumed2 = self.store.consume_promo_code(code)
        self.assertIsNotNone(consumed1)
        self.assertIsNotNone(consumed2)
        self.assertEqual(int(consumed2["used_count"]), 2)

    def test_cycle_reset_does_not_resurrect_switched_country_slots(self) -> None:
        prof = self.store.create_profile(
            xui_inbound_id=1,
            transport="tcp",
            profile_mode="anonymous",
            family_label=None,
            xui_email="anon-cycle-test",
            xui_client_id="11111111-1111-4111-8111-111111111111",
            xui_sub_id="subcycletest0001",
            expires_at=4_000_000_000,
            device_limit=3,
        )
        pub_id = prof["public_id"]
        # Slot 1 originally on NL, then switched to DE (so NL enabled=0, DE enabled=1)
        self.store.create_awg_slot(
            profile_public_id=pub_id,
            slot_index=1,
            slot_label="Phone",
            public_key="pub_nl_11111111111111111111111111111111111=",
            private_key_enc="priv_nl_1111111111111111111111111111111111=",
            preshared_key="psk_nl_11111111111111111111111111111111111=",
            client_ip="10.8.1.10/32",
            server_code="nl",
            enabled=True,
        )
        self.store.create_awg_slot(
            profile_public_id=pub_id,
            slot_index=1,
            slot_label="Phone",
            public_key="pub_de_22222222222222222222222222222222222=",
            private_key_enc="priv_de_2222222222222222222222222222222222=",
            preshared_key="psk_de_22222222222222222222222222222222222=",
            client_ip="10.8.3.10/32",
            server_code="de",
            enabled=True,
        )
        self.store.switch_awg_slot_active_server(pub_id, 1, "de")

        # Force a cycle rollover
        with self.store.transaction() as conn:
            conn.execute("UPDATE profiles SET awg_reset_at = 1 WHERE public_id = ?", (pub_id,))

        self.store.ensure_awg_cycle_up_to_date(pub_id)
        with self.store.read_connection() as conn:
            rows = conn.execute(
                "SELECT server_code, enabled FROM awg_slots WHERE profile_public_id = ? AND slot_index = 1",
                (pub_id,),
            ).fetchall()
        by_srv = {r["server_code"]: int(r["enabled"]) for r in rows}
        self.assertEqual(by_srv.get("de"), 1)
        self.assertEqual(by_srv.get("nl"), 0)

    def test_decrypt_wg_secret_fails_closed_on_corrupted_ciphertext(self) -> None:
        with self.assertRaises(ValueError):
            decrypt_wg_secret("enc:v1:not-a-valid-fernet-token")

    def test_encrypt_wg_secret_roundtrip(self) -> None:
        raw = "test-wg-key-material"
        enc = encrypt_wg_secret(raw)
        self.assertTrue(enc.startswith("enc:v1:"))
        self.assertEqual(decrypt_wg_secret(enc), raw)

    def test_bridge_email_url_rejects_unapproved_hosts_and_phishing_tg(self) -> None:
        self.assertFalse(_is_approved_email_url("https://example.com/phish", {"myvpn.org"}))
        self.assertTrue(_is_approved_email_url("https://sub.myvpn.org/order/1", {"myvpn.org"}))
        self.assertFalse(
            _is_approved_email_url(
                "https://t.me/evil_phish_bot?start=1",
                {"myvpn.org"},
                approved_bot_username="MyOfficialBot",
            )
        )
        self.assertTrue(
            _is_approved_email_url(
                "https://t.me/MyOfficialBot?start=1",
                {"myvpn.org"},
                approved_bot_username="MyOfficialBot",
            )
        )


if __name__ == "__main__":
    unittest.main()
