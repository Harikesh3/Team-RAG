"""AES-256-GCM file encryption using 32-byte raw keys."""

from __future__ import annotations

import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 32
NONCE_SIZE = 12
MAGIC = b"VAULT1"


def generate_key() -> bytes:
    return os.urandom(KEY_SIZE)


def encrypt_file(key: bytes, plaintext_path: str | Path, ciphertext_path: str | Path) -> None:
    if len(key) != KEY_SIZE:
        raise ValueError(f"Key must be exactly {KEY_SIZE} bytes")

    plaintext = Path(plaintext_path).read_bytes()
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)

    Path(ciphertext_path).write_bytes(MAGIC + nonce + ciphertext)


def is_vault_file(path: str | Path) -> bool:
    p = Path(path)
    if not p.is_file():
        return False
    try:
        with p.open("rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def decrypt_file(key: bytes, ciphertext_path: str | Path, plaintext_path: str | Path) -> None:
    if len(key) != KEY_SIZE:
        raise ValueError(f"Key must be exactly {KEY_SIZE} bytes")

    blob = Path(ciphertext_path).read_bytes()
    if not blob.startswith(MAGIC):
        raise ValueError("Not a valid vault file (bad header)")

    nonce = blob[len(MAGIC) : len(MAGIC) + NONCE_SIZE]
    ciphertext = blob[len(MAGIC) + NONCE_SIZE :]
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise ValueError(
            "Decryption failed: wrong key or damaged vault. "
            "Use both original USB drives from the same setup."
        ) from exc

    Path(plaintext_path).write_bytes(plaintext)


def metadata_path(vault_path: str | Path) -> Path:
    return Path(vault_path).with_name(f"{Path(vault_path).name}.meta")


def write_vault_metadata(vault_path: str | Path, original_name: str) -> None:
    payload = {"original_name": original_name, "version": 1}
    metadata_path(vault_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


def read_vault_metadata(vault_path: str | Path) -> dict | None:
    path = metadata_path(vault_path)
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None
