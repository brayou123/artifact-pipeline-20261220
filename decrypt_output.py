#!/usr/bin/env python3
"""Decrypt and safely extract the generic build artifact."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import os
from pathlib import Path, PurePosixPath
import tarfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"BLDOUT01"
LABEL = b"BUILD_OUTPUT_ARTIFACT_V1"
AAD = b"generic protected build output v1"
ALLOWED = {"manifest.json", "pool.bin", "engine.cpp", "config.py", "scan_local.py", "README.txt", "SHA256SUMS.txt", "runner_error.log"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("artifact", type=Path, help="downloaded result.enc")
    ap.add_argument("--out", type=Path, default=Path("build_result"))
    args = ap.parse_args()
    key_text = os.environ.get("BUILD_BUNDLE_KEY", "").strip()
    if len(key_text) != 64:
        raise SystemExit("STOP: set BUILD_BUNDLE_KEY to the 64-character hex key")
    try:
        master = bytes.fromhex(key_text)
    except ValueError as exc:
        raise SystemExit("STOP: BUILD_BUNDLE_KEY is not hexadecimal") from exc
    if len(master) != 32:
        raise SystemExit("STOP: BUILD_BUNDLE_KEY must decode to 32 bytes")

    blob = args.artifact.read_bytes()
    if len(blob) < 36 or blob[:8] != MAGIC:
        raise SystemExit("STOP: invalid encrypted result format")
    derived = hmac.new(master, LABEL, hashlib.sha256).digest()
    plain = AESGCM(derived).decrypt(blob[8:20], blob[20:], AAD)
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"STOP: destination is not empty: {args.out}")
    args.out.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(plain), mode="r:gz") as tf:
        for member in tf.getmembers():
            name = PurePosixPath(member.name)
            if (name.is_absolute() or ".." in name.parts or len(name.parts) != 1 or
                    not member.isfile() or name.name not in ALLOWED or name.name in seen):
                raise ValueError("encrypted result contains an unexpected member")
            src = tf.extractfile(member)
            if src is None:
                raise ValueError("unreadable result member")
            target = args.out / name.name
            with target.open("xb") as dst:
                dst.write(src.read())
            target.chmod(0o600)
            seen.add(name.name)
    if "runner_error.log" in seen:
        print("RESULT=BUILD_FAILED; inspect runner_error.log")
        return 1
    required = {"manifest.json", "pool.bin", "engine.cpp", "config.py", "scan_local.py", "README.txt", "SHA256SUMS.txt"}
    if seen != required:
        raise ValueError("result package is incomplete")
    print("RESULT=DECRYPTED")
    print("DIRECTORY=" + str(args.out))
    print("NEXT=verify SHA256SUMS.txt, then run scan_local.py locally")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
