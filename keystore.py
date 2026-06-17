"""2-of-2 Shamir key splitting with per-drive HMAC hardware binding."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from sslib.randomness import UrandomReader
from sslib.shamir import shamir

from usb_drives import drive_root

SHARE_FILENAME = "vault_share.dat"
THRESHOLD = 2
TOTAL_SHARES = 2
VERSION = 1


class KeystoreError(Exception):
    """Base error for keystore operations."""


class ShareNotFoundError(KeystoreError):
    pass


class WrongDriveError(KeystoreError):
    pass


class ShareCorruptedError(KeystoreError):
    pass


class InsufficientSharesError(KeystoreError):
    pass


def _serial_tag(serial: str) -> str:
    return hashlib.sha256(serial.encode("utf-8")).hexdigest()[:16]


def _hmac_key(serial: str) -> bytes:
    return hashlib.sha256(f"vault-bind:{serial}".encode("utf-8")).digest()


def _sign_payload(serial: str, payload: bytes) -> str:
    return hmac.new(_hmac_key(serial), payload, hashlib.sha256).hexdigest()


def _canonical_payload(record: dict) -> bytes:
    body = {
        "version": record["version"],
        "required_shares": record["required_shares"],
        "prime_mod": record["prime_mod"],
        "index": record["index"],
        "share": record["share"],
        "serial_tag": record["serial_tag"],
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def share_path(drive_letter_or_root: str) -> Path:
    root = drive_letter_or_root
    if len(root.rstrip("\\/")) <= 2:
        root = drive_root(root)
    return Path(root) / SHARE_FILENAME


def split_and_write_shares(
    key: bytes,
    drive_a: str,
    serial_a: str,
    drive_b: str,
    serial_b: str,
) -> None:
    if len(key) != 32:
        raise ValueError("Key must be exactly 32 bytes")

    split = shamir.split_secret(
        key, THRESHOLD, TOTAL_SHARES, randomness_source=UrandomReader()
    )
    prime_hex = split["prime_mod"].hex()
    targets = [
        (drive_a, serial_a, split["shares"][0]),
        (drive_b, serial_b, split["shares"][1]),
    ]

    for drive, serial, (index, share_bytes) in targets:
        record = {
            "version": VERSION,
            "required_shares": THRESHOLD,
            "prime_mod": prime_hex,
            "index": index,
            "share": share_bytes.hex(),
            "serial_tag": _serial_tag(serial),
        }
        record["hmac"] = _sign_payload(serial, _canonical_payload(record))
        path = share_path(drive)
        path.write_text(json.dumps(record, indent=2), encoding="utf-8")


def read_share(drive_letter_or_root: str, serial: str) -> dict:
    path = share_path(drive_letter_or_root)
    if not path.exists():
        raise ShareNotFoundError(f"No share file on drive ({path})")

    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ShareCorruptedError("Share file is unreadable or corrupted") from exc

    stored_hmac = record.pop("hmac", None)
    if not stored_hmac:
        raise ShareCorruptedError("Share file is missing integrity data")

    payload = _canonical_payload(record)
    expected = _sign_payload(serial, payload)

    if hmac.compare_digest(stored_hmac, expected):
        record["hmac"] = stored_hmac
        return record

    if record.get("serial_tag") == _serial_tag(serial):
        raise ShareCorruptedError(
            "Share file on this drive is corrupted or was tampered with"
        )
    raise WrongDriveError(
        "Share file is not bound to this physical USB drive "
        "(copying the file to another drive will not work)"
    )


def reconstruct_key(shares: list[dict]) -> bytes:
    if len(shares) < THRESHOLD:
        raise InsufficientSharesError(
            f"Need {THRESHOLD} shares, got {len(shares)}"
        )

    prime_mod = bytes.fromhex(shares[0]["prime_mod"])
    shamir_shares = [(s["index"], bytes.fromhex(s["share"])) for s in shares[:THRESHOLD]]

    try:
        return shamir.recover_secret(
            {
                "required_shares": THRESHOLD,
                "prime_mod": prime_mod,
                "shares": shamir_shares,
            }
        )
    except ValueError as exc:
        raise InsufficientSharesError(str(exc)) from exc


def load_key_from_drives(
    drive_a: str,
    serial_a: str,
    drive_b: str,
    serial_b: str,
) -> bytes:
    share_a = read_share(drive_a, serial_a)
    share_b = read_share(drive_b, serial_b)
    if not shares_compatible(share_a, share_b):
        raise InsufficientSharesError(
            "These two drives do not contain a matching key pair. "
            "Pick the two USB drives used during setup."
        )
    return reconstruct_key([share_a, share_b])


def shares_compatible(share_a: dict, share_b: dict) -> bool:
    if share_a.get("prime_mod") != share_b.get("prime_mod"):
        return False
    if share_a.get("index") == share_b.get("index"):
        return False
    return True


def try_read_share(drive_letter_or_root: str, serial: str) -> dict | None:
    try:
        return read_share(drive_letter_or_root, serial)
    except KeystoreError:
        return None


def drive_share_status(drive_letter_or_root: str, serial: str) -> str:
    path = share_path(drive_letter_or_root)
    if not path.exists():
        return "no_share"

    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return "corrupt"

    if record.get("serial_tag") != _serial_tag(serial):
        return "wrong_drive"

    stored_hmac = record.pop("hmac", None)
    if not stored_hmac:
        return "corrupt"

    expected = _sign_payload(serial, _canonical_payload(record))
    if hmac.compare_digest(stored_hmac, expected):
        return "ready"
    return "corrupt"


SHARE_STATUS_LABELS = {
    "ready": "READY",
    "no_share": "no share",
    "wrong_drive": "wrong USB",
    "corrupt": "corrupt",
}


def find_compatible_pairs(drives: list[dict]) -> list[tuple[dict, dict]]:
    loaded: list[tuple[dict, dict]] = []
    for drive in drives:
        share = try_read_share(drive["root"], drive["serial"])
        if share:
            loaded.append((drive, share))

    pairs: list[tuple[dict, dict]] = []
    for i, (drive_a, share_a) in enumerate(loaded):
        for drive_b, share_b in loaded[i + 1 :]:
            if shares_compatible(share_a, share_b):
                pairs.append((drive_a, drive_b))
    return pairs
