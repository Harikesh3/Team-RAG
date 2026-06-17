# DUAL-CRYPT — 2-of-2 USB Shamir Key Demo

Two physical USB drives. Both required. Neither alone reveals anything.

The encryption key is split with **2-of-2 Shamir secret sharing** (`sslib`) and each share is **HMAC-bound** to that drive's hardware serial. Copying a share file to another drive does not work — the math is tied to the original hardware.

## Quick start (Windows)

Double-click **`run.bat`** in the project folder, or:

```bash
pip install -r requirements.txt
python test_e2e_demo.py    # verify all security properties
python dual_crypt_app.py  # launch the GUI
```

## Demo flow

1. **Setup** — pick two USB drives, choose a file, click **Generate Key → Split to Drives → Encrypt**.
2. Each drive gets a `vault_share.dat` file bound to its serial.
3. **Live Access** — open the vault, click **Start live session**, insert both drives. View the file while drives are connected.
4. **Auto lock** — remove either USB drive and the decrypted copy is wiped instantly. The `.vault` file stays encrypted on disk.

## Security properties (tested)

| Test | What it proves |
|------|----------------|
| Shamir round-trip | Real finite-field math, 32-byte keys |
| One share alone | Threshold enforced — partial data is useless |
| Clone protection | Copied share on a different drive fails HMAC |
| Corruption | Tampered share on the same drive is detected |
| Full pipeline | Split → encrypt → reconstruct → decrypt |

## Before your demo

1. Confirm both pendrives show **[READY]** (not `wrong USB` or `no share`) in the drive list after Refresh.
2. If you re-encrypted after an update, run **Setup** again — shares are bound to each drive's volume serial.
3. Do a full dry run with unplug/replug — the watcher polls every **2 seconds**.

## Files

| File | Role |
|------|------|
| `crypto_core.py` | AES-256-GCM encrypt/decrypt |
| `keystore.py` | Shamir split + HMAC hardware binding |
| `usb_drives.py` | WMI removable drive detection |
| `dual_crypt_app.py` | Tkinter GUI with live auto-lock sessions |
| `secure_session.py` | Temporary decrypt + wipe on USB removal |
| `test_e2e_demo.py` | Permanent security proof suite |

## Pitch line for judges

> Someone can steal one pendrive and copy the share byte-for-byte onto a new drive — it still won't work. Security isn't concealment; the share is cryptographically bound to that specific piece of hardware.
