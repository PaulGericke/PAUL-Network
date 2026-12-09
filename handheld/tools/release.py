#!/usr/bin/env python3
"""PAUL-Handheld: Release-Key erzeugen und Firmware für das WLAN-Update signieren.

  python3 release.py keygen  /root/paul-release-key/handheld_ed25519.pem
      -> legt den privaten Schlüssel an (chmod 600) und gibt den Public Key (Base64)
         aus. Den trägt man in firmware/src/config.h als OTA_RELEASE_PUBKEY ein.

  python3 release.py sign /root/paul-release-key/handheld_ed25519.pem firmware.bin 0.5.2 \
          https://paulnetwork.io/handheld/ /var/www/paulnetwork/handheld/
      -> kopiert die Firmware als paul-handheld-0.5.2.bin und schreibt firmware.json.

Signiert wird: "paul-handheld-fw-v1|<version>|<size>|<sha256hex>" (Ed25519).
Der private Schlüssel verlässt den Server nie.
"""
import base64
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def keygen(path):
    path = Path(path)
    if path.exists():
        sys.exit(f"{path} existiert schon - nicht überschreiben!")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    print(public_b64(key))


def public_b64(key):
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def sign(keyfile, binfile, version, base_url, outdir):
    key = serialization.load_pem_private_key(Path(keyfile).read_bytes(), password=None)
    data = Path(binfile).read_bytes()
    if len(data) < 100_000 or data[0] != 0xE9:
        sys.exit("Das sieht nicht nach einer ESP32-Firmware (.bin) aus.")
    sha = hashlib.sha256(data).hexdigest()
    msg = f"paul-handheld-fw-v1|{version}|{len(data)}|{sha}".encode()
    name = f"paul-handheld-{version}.bin"
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(binfile, out / name)
    manifest = {
        "version": version,
        "url": base_url.rstrip("/") + "/" + name,
        "size": len(data),
        "sha256": sha,
        "sig": base64.b64encode(key.sign(msg)).decode(),
        "pubkey": public_b64(key),
    }
    tmp = out / "firmware.json.tmp"
    tmp.write_text(json.dumps(manifest, indent=1))
    tmp.replace(out / "firmware.json")
    print(json.dumps(manifest, indent=1))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "keygen":
        keygen(sys.argv[2])
    elif len(sys.argv) == 7 and sys.argv[1] == "sign":
        sign(*sys.argv[2:])
    else:
        sys.exit(__doc__)
