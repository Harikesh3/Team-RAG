"""Temporary decrypted file sessions that lock when USB drives are removed."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

import crypto_core

SESSION_ROOT = Path(tempfile.gettempdir()) / "DualCryptSessions"


@dataclass
class LiveSession:
    vault_path: Path
    temp_path: Path
    display_name: str
    drive_a_letter: str
    drive_b_letter: str


def _session_id(vault_path: str | Path) -> str:
    resolved = str(Path(vault_path).resolve())
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:16]


def session_dir(vault_path: str | Path) -> Path:
    return SESSION_ROOT / _session_id(vault_path)


def cleanup_stale_sessions() -> None:
    if not SESSION_ROOT.exists():
        return
    for child in SESSION_ROOT.iterdir():
        if child.is_dir():
            shutil.rmtree(child, ignore_errors=True)


def secure_wipe(path: str | Path) -> None:
    target = Path(path)
    if not target.exists():
        return
    try:
        size = target.stat().st_size
        if size > 0:
            with target.open("r+b") as fh:
                fh.write(b"\x00" * min(size, 1024 * 1024))
                fh.flush()
                os.fsync(fh.fileno())
    except OSError:
        pass
    try:
        target.unlink(missing_ok=True)
    except OSError:
        pass


def lock_session(session: LiveSession | None) -> None:
    if session is None:
        return
    secure_wipe(session.temp_path)
    folder = session.temp_path.parent
    if folder.exists() and folder.is_dir():
        shutil.rmtree(folder, ignore_errors=True)


def read_display_name(vault_path: str | Path) -> str:
    meta = crypto_core.read_vault_metadata(vault_path)
    if meta and meta.get("original_name"):
        return str(meta["original_name"])
    stem = Path(vault_path).stem
    return stem if stem else Path(vault_path).name


def create_live_session(
    vault_path: str | Path,
    key: bytes,
    drive_a_letter: str,
    drive_b_letter: str,
) -> LiveSession:
    vault = Path(vault_path)
    display_name = read_display_name(vault)
    folder = session_dir(vault)
    if folder.exists():
        shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True, exist_ok=True)
    temp_path = folder / display_name
    crypto_core.decrypt_file(key, vault, temp_path)
    return LiveSession(
        vault_path=vault,
        temp_path=temp_path,
        display_name=display_name,
        drive_a_letter=drive_a_letter.upper(),
        drive_b_letter=drive_b_letter.upper(),
    )


def pair_still_present(session: LiveSession, drives: list[dict]) -> bool:
    letters = {d["letter"].upper() for d in drives}
    return session.drive_a_letter in letters and session.drive_b_letter in letters


def write_session_state(session: LiveSession) -> None:
    state_path = session.temp_path.parent / "session.json"
    state_path.write_text(
        json.dumps(
            {
                "vault": str(session.vault_path),
                "temp": str(session.temp_path),
                "display_name": session.display_name,
                "drive_a": session.drive_a_letter,
                "drive_b": session.drive_b_letter,
            }
        ),
        encoding="utf-8",
    )
