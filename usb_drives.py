"""Removable USB drive discovery via WMI (Windows)."""

from __future__ import annotations

import string
import sys
from typing import Callable

DriveInfo = dict[str, str]

_wmi_query_fn: Callable[[], list[DriveInfo]] | None = None


def drive_root(letter: str) -> str:
    """Normalize a drive letter to a Windows root path (e.g. E: -> E:\\)."""
    letter = letter.strip().upper().rstrip("\\/")
    if len(letter) == 1 and letter in string.ascii_uppercase:
        letter = f"{letter}:"
    if not letter.endswith(":"):
        raise ValueError(f"Invalid drive letter: {letter!r}")
    return letter + "\\"


def _format_volume_serial(vol_serial: object) -> str:
    """Normalize WMI VolumeSerialNumber (int or hex string) to VOL-XXXXXXXX."""
    if isinstance(vol_serial, int):
        return f"VOL-{vol_serial:08X}"
    text = str(vol_serial).strip().upper()
    if text.startswith("0X"):
        text = text[2:]
    if not text:
        raise ValueError("empty volume serial")
    return f"VOL-{int(text, 16):08X}"


def _default_wmi_query() -> list[DriveInfo]:
    if sys.platform != "win32":
        return []

    import wmi

    c = wmi.WMI()
    drives: list[DriveInfo] = []

    for logical in c.Win32_LogicalDisk(DriveType=2):
        letter = logical.DeviceID
        if not letter:
            continue

        label = logical.VolumeName or "Removable"
        serial = "NO SERIAL"

        vol_serial = getattr(logical, "VolumeSerialNumber", None)
        if vol_serial is not None:
            try:
                serial = _format_volume_serial(vol_serial)
            except ValueError:
                serial = "NO SERIAL"
        if serial == "NO SERIAL":
            for disk in c.Win32_DiskDrive():
                if not disk.SerialNumber:
                    continue
                for partition in disk.associators("Win32_DiskDriveToDiskPartition"):
                    for ld in partition.associators("Win32_LogicalDiskToPartition"):
                        if ld.DeviceID == letter:
                            serial = disk.SerialNumber.strip()
                            break
                    if serial != "NO SERIAL":
                        break
                if serial != "NO SERIAL":
                    break

        drives.append(
            {
                "letter": letter,
                "label": label,
                "serial": serial,
                "root": drive_root(letter),
            }
        )

    return drives


def set_wmi_query_fn(fn: Callable[[], list[DriveInfo]] | None) -> None:
    """Inject a mock drive list for tests (pass None to restore default)."""
    global _wmi_query_fn
    _wmi_query_fn = fn


def list_removable_drives() -> list[DriveInfo]:
    fn = _wmi_query_fn if _wmi_query_fn is not None else _default_wmi_query
    return fn()


def find_drive_by_letter(letter: str) -> DriveInfo | None:
    target = letter.strip().upper()
    if len(target) == 1:
        target = f"{target}:"
    for drive in list_removable_drives():
        if drive["letter"].upper() == target:
            return drive
    return None
