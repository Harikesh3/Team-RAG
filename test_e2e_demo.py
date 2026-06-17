"""End-to-end security tests for the 2-of-2 DUAL-CRYPT demo."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

import crypto_core
import keystore
from keystore import (
    InsufficientSharesError,
    ShareCorruptedError,
    WrongDriveError,
)
from sslib.randomness import UrandomReader
from sslib.shamir import shamir
from usb_drives import set_wmi_query_fn


def _mock_drives(root_a: Path, root_b: Path, serial_a: str, serial_b: str):
    def query():
        return [
            {
                "letter": "A:",
                "label": "MockA",
                "serial": serial_a,
                "root": str(root_a) + ("" if str(root_a).endswith(("/", "\\")) else "/"),
            },
            {
                "letter": "B:",
                "label": "MockB",
                "serial": serial_b,
                "root": str(root_b) + ("" if str(root_b).endswith(("/", "\\")) else "/"),
            },
        ]

    return query


class TestShamirBasics(unittest.TestCase):
    def test_sslib_round_trip(self) -> None:
        secret = b"\x01" * 32
        split = shamir.split_secret(secret, 2, 2, randomness_source=UrandomReader())
        recovered = shamir.recover_secret(split)
        self.assertEqual(recovered, secret)

    def test_one_share_rejected(self) -> None:
        secret = b"\xab" * 32
        split = shamir.split_secret(secret, 2, 2, randomness_source=UrandomReader())
        with self.assertRaises(ValueError):
            shamir.recover_secret(
                {
                    "required_shares": 2,
                    "prime_mod": split["prime_mod"],
                    "shares": [split["shares"][0]],
                }
            )


class TestKeystoreSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root_a = Path(self.tmp.name) / "drive_a"
        self.root_b = Path(self.tmp.name) / "drive_b"
        self.root_a.mkdir()
        self.root_b.mkdir()
        self.serial_a = "SERIAL-AAA-111"
        self.serial_b = "SERIAL-BBB-222"
        self.key = crypto_core.generate_key()
        keystore.split_and_write_shares(
            self.key,
            str(self.root_a),
            self.serial_a,
            str(self.root_b),
            self.serial_b,
        )

    def tearDown(self) -> None:
        set_wmi_query_fn(None)
        self.tmp.cleanup()

    def test_basic_reconstruction(self) -> None:
        recovered = keystore.load_key_from_drives(
            str(self.root_a),
            self.serial_a,
            str(self.root_b),
            self.serial_b,
        )
        self.assertEqual(recovered, self.key)

    def test_one_share_insufficient(self) -> None:
        share_a = keystore.read_share(str(self.root_a), self.serial_a)
        with self.assertRaises(InsufficientSharesError):
            keystore.reconstruct_key([share_a])

    def test_clone_protection(self) -> None:
        clone_root = Path(self.tmp.name) / "drive_clone"
        clone_root.mkdir()
        shutil.copy2(
            keystore.share_path(str(self.root_a)),
            keystore.share_path(str(clone_root)),
        )
        with self.assertRaises(WrongDriveError):
            keystore.read_share(str(clone_root), "SERIAL-CLONE-999")

    def test_corruption_detected(self) -> None:
        path = keystore.share_path(str(self.root_a))
        data = json.loads(path.read_text(encoding="utf-8"))
        data["share"] = "00" + data["share"][2:]
        path.write_text(json.dumps(data), encoding="utf-8")

        with self.assertRaises(ShareCorruptedError) as ctx:
            keystore.read_share(str(self.root_a), self.serial_a)
        self.assertIn("corrupted", str(ctx.exception).lower())


class TestEndToEndPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root_a = Path(self.tmp.name) / "drive_a"
        self.root_b = Path(self.tmp.name) / "drive_b"
        self.root_a.mkdir()
        self.root_b.mkdir()
        self.serial_a = "SERIAL-AAA-111"
        self.serial_b = "SERIAL-BBB-222"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_find_compatible_pairs(self) -> None:
        key = crypto_core.generate_key()
        keystore.split_and_write_shares(
            key,
            str(self.root_a),
            self.serial_a,
            str(self.root_b),
            self.serial_b,
        )
        drives = [
            {"letter": "A:", "root": str(self.root_a), "serial": self.serial_a},
            {"letter": "B:", "root": str(self.root_b), "serial": self.serial_b},
        ]
        pairs = keystore.find_compatible_pairs(drives)
        self.assertEqual(len(pairs), 1)

    def test_incompatible_shares_rejected(self) -> None:
        key_a = crypto_core.generate_key()
        key_b = crypto_core.generate_key()
        root_c = Path(self.tmp.name) / "drive_c"
        root_d = Path(self.tmp.name) / "drive_d"
        root_c.mkdir()
        root_d.mkdir()
        keystore.split_and_write_shares(
            key_a,
            str(self.root_a),
            self.serial_a,
            str(self.root_b),
            self.serial_b,
        )
        keystore.split_and_write_shares(
            key_b,
            str(root_c),
            "SERIAL-CCC-333",
            str(root_d),
            "SERIAL-DDD-444",
        )
        share_a = keystore.read_share(str(self.root_a), self.serial_a)
        share_c = keystore.read_share(str(root_c), "SERIAL-CCC-333")
        self.assertFalse(keystore.shares_compatible(share_a, share_c))

    def test_encrypt_split_decrypt(self) -> None:
        work = Path(self.tmp.name)
        plaintext = work / "secret.txt"
        vault = work / "secret.vault"
        decrypted = work / "secret_out.txt"
        plaintext.write_text("Judge demo payload — both drives required.", encoding="utf-8")

        key = crypto_core.generate_key()
        keystore.split_and_write_shares(
            key,
            str(self.root_a),
            self.serial_a,
            str(self.root_b),
            self.serial_b,
        )
        crypto_core.encrypt_file(key, plaintext, vault)
        crypto_core.write_vault_metadata(vault, "secret.txt")

        recovered = keystore.load_key_from_drives(
            str(self.root_a),
            self.serial_a,
            str(self.root_b),
            self.serial_b,
        )
        crypto_core.decrypt_file(recovered, vault, decrypted)

        self.assertEqual(
            decrypted.read_text(encoding="utf-8"),
            plaintext.read_text(encoding="utf-8"),
        )


def main() -> int:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    suite.addTests(loader.loadTestsFromTestCase(TestShamirBasics))
    suite.addTests(loader.loadTestsFromTestCase(TestKeystoreSecurity))
    suite.addTests(loader.loadTestsFromTestCase(TestEndToEndPipeline))

    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
