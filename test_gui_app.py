"""GUI and helper tests for DUAL-CRYPT."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import crypto_core
from dual_crypt_app import (
    FilePickerZone,
    DualCryptApp,
    _format_size,
    _normalize_drive_letter,
    _parse_drop_paths,
)
from usb_drives import set_wmi_query_fn


class TestHelpers(unittest.TestCase):
    def test_format_size(self) -> None:
        self.assertEqual(_format_size(500), "500 B")
        self.assertEqual(_format_size(2048), "2.0 KB")

    def test_normalize_drive_letter(self) -> None:
        self.assertEqual(_normalize_drive_letter("e"), "E:")
        self.assertEqual(_normalize_drive_letter("E:"), "E:")

    def test_is_vault_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "secret.vault"
            bad = root / "bad.vault"
            src = root / "plain.txt"
            src.write_text("hello", encoding="utf-8")
            key = crypto_core.generate_key()
            crypto_core.encrypt_file(key, src, good)
            bad.write_bytes(b"NOTVAULT")
            self.assertTrue(crypto_core.is_vault_file(good))
            self.assertFalse(crypto_core.is_vault_file(bad))
            self.assertFalse(crypto_core.is_vault_file(root / "missing.vault"))


class TestFilePickerZone(unittest.TestCase):
    def setUp(self) -> None:
        self.app = DualCryptApp()
        self.app.withdraw()

    def tearDown(self) -> None:
        self.app.destroy()

    def test_set_and_clear_path(self) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(b"demo")
            path = tmp.name
        picker = FilePickerZone(self.app, title="T", hint="H", browse_title="B")
        picker.set_path(path, notify=False)
        self.assertEqual(picker.get_path(), path)
        self.assertIn("[OK]", picker._icon_lbl.cget("text"))
        picker.clear()
        self.assertIsNone(picker.get_path())
        self.assertEqual(picker._path_var.get(), "No file selected")

    def test_on_change_not_called_when_notify_false(self) -> None:
        calls: list[str] = []

        def on_change(p: str) -> None:
            calls.append(p)

        picker = FilePickerZone(
            self.app,
            title="T",
            hint="H",
            browse_title="B",
            on_change=on_change,
        )
        picker.set_path("C:/fake/demo.txt", notify=False)
        self.assertEqual(calls, [])


class TestDualCryptApp(unittest.TestCase):
    def setUp(self) -> None:
        self.app = DualCryptApp()
        self.app.withdraw()

    def tearDown(self) -> None:
        set_wmi_query_fn(None)
        self.app.destroy()

    def test_refresh_populates_drive_lists(self) -> None:
        set_wmi_query_fn(
            lambda: [
                {"letter": "E:", "label": "USB1", "serial": "AAA", "root": "E:\\"},
                {"letter": "F:", "label": "USB2", "serial": "BBB", "root": "F:\\"},
            ]
        )
        self.app.refresh_drives()
        self.assertEqual(self.app.drive_list.size(), 2)
        self.assertEqual(self.app._drives[0]["letter"], "E:")

    def test_use_selected_drives_from_indices(self) -> None:
        set_wmi_query_fn(
            lambda: [
                {"letter": "E:", "label": "USB1", "serial": "AAA", "root": "E:\\"},
                {"letter": "F:", "label": "USB2", "serial": "BBB", "root": "F:\\"},
            ]
        )
        self.app.refresh_drives()
        self.app.drive_list.selection_set(0, 1)
        self.app._use_selected_drives()
        self.assertEqual(self.app.drive_a_var.get(), "E:")
        self.assertEqual(self.app.drive_b_var.get(), "F:")

    def test_encrypt_selection_autofills_vault_path(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".docx", delete=False) as tmp:
            path = tmp.name
        self.app._on_encrypt_file_selected(path)
        expected = str(Path(path).with_suffix(".vault"))
        self.assertEqual(self.app.vault_out_picker.get_path(), expected)

    @patch("dual_crypt_app.messagebox.showwarning")
    def test_invalid_vault_rejected(self, mock_warn) -> None:
        with tempfile.NamedTemporaryFile(suffix=".vault", delete=False) as tmp:
            tmp.write(b"NOTVAULT")
            path = tmp.name
        self.app._on_vault_selected(path)
        mock_warn.assert_called_once()
        self.assertIsNone(self.app.vault_in_picker.get_path())

    def test_parse_drop_paths_handles_braced_paths(self) -> None:
        data = r"{C:/Users/Test/my file.txt} C:/other.bin"
        paths = _parse_drop_paths(self.app, data)
        self.assertGreaterEqual(len(paths), 1)


if __name__ == "__main__":
    unittest.main()
