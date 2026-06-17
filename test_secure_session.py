"""Tests for live secure session locking."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import crypto_core
import keystore
import secure_session


class TestSecureSession(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.root_a = self.root / "drive_a"
        self.root_b = self.root / "drive_b"
        self.root_a.mkdir()
        self.root_b.mkdir()
        self.plain = self.root / "report.pdf"
        self.vault = self.root / "report.vault"
        self.plain.write_bytes(b"%PDF-demo-content")
        self.key = crypto_core.generate_key()
        keystore.split_and_write_shares(
            self.key,
            str(self.root_a),
            "SERIAL-A",
            str(self.root_b),
            "SERIAL-B",
        )
        crypto_core.encrypt_file(self.key, self.plain, self.vault)
        crypto_core.write_vault_metadata(self.vault, "report.pdf")

    def tearDown(self) -> None:
        secure_session.cleanup_stale_sessions()
        self.tmp.cleanup()

    def test_create_and_lock_session(self) -> None:
        session = secure_session.create_live_session(
            self.vault, self.key, "E:", "F:"
        )
        self.assertTrue(session.temp_path.exists())
        self.assertEqual(session.display_name, "report.pdf")
        secure_session.lock_session(session)
        self.assertFalse(session.temp_path.exists())

    def test_pair_still_present(self) -> None:
        session = secure_session.create_live_session(
            self.vault, self.key, "E:", "F:"
        )
        drives = [{"letter": "E:"}, {"letter": "G:"}]
        self.assertFalse(secure_session.pair_still_present(session, drives))
        drives = [{"letter": "E:"}, {"letter": "F:"}]
        self.assertTrue(secure_session.pair_still_present(session, drives))
        secure_session.lock_session(session)

    def test_read_display_name_from_metadata(self) -> None:
        self.assertEqual(secure_session.read_display_name(self.vault), "report.pdf")


if __name__ == "__main__":
    unittest.main()
