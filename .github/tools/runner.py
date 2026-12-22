#!/usr/bin/env python3
"""Protected, generic CI runner for a configurable Tame-pool build."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SOURCE_MAGIC = b"BLDSRC01"
OUTPUT_MAGIC = b"BLDOUT01"
SOURCE_LABEL = b"BUILD_SOURCE_PACKAGE_V1"
OUTPUT_LABEL = b"BUILD_OUTPUT_ARTIFACT_V1"
SOURCE_AAD = b"generic protected source package v1"
OUTPUT_AAD = b"generic protected build output v1"
SOURCE_FILES = {
    "build.py", "config.py", "convert_pool.py", "engine.cpp", "scan_local.py", "README.txt"
}


def derive_key(master: bytes, label: bytes) -> bytes:
    return hmac.new(master, label, hashlib.sha256).digest()


def safe_extract_source(blob: bytes, destination: Path) -> None:
    seen: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for member in tf.getmembers():
            name = PurePosixPath(member.name)
            if (name.is_absolute() or ".." in name.parts or len(name.parts) != 1 or
                    not member.isfile() or name.name not in SOURCE_FILES or name.name in seen):
                raise ValueError("source package contains an unexpected member")
            src = tf.extractfile(member)
            if src is None:
                raise ValueError("source package member is unreadable")
            target = destination / name.name
            with target.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            target.chmod(0o700 if member.mode & 0o111 else 0o600)
            seen.add(name.name)
    if seen != SOURCE_FILES:
        missing = sorted(SOURCE_FILES - seen)
        raise ValueError("source package is incomplete: " + ",".join(missing))


def make_tar(paths: list[Path]) -> bytes:
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w:gz", compresslevel=6) as tf:
        for path in sorted(paths, key=lambda p: p.name):
            if not path.is_file() or path.name in (".", ".."):
                raise ValueError("build output contains a non-file")
            info = tf.gettarinfo(str(path), arcname=path.name)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            with path.open("rb") as src:
                tf.addfile(info, src)
    return payload.getvalue()


def write_sealed(master: bytes, output_path: Path, plaintext: bytes) -> None:
    nonce = os.urandom(12)
    sealed = AESGCM(derive_key(master, OUTPUT_LABEL)).encrypt(nonce, plaintext, OUTPUT_AAD)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(OUTPUT_MAGIC + nonce + sealed)
    output_path.chmod(0o600)


def make_failure_artifact(master: bytes, output_path: Path, detail: str) -> None:
    data = ("Build failed. Private diagnostics follow.\n" + detail + "\n").encode("utf-8", "replace")
    temp = output_path.parent / "runner_error.log"
    temp.write_bytes(data)
    try:
        write_sealed(master, output_path, make_tar([temp]))
    finally:
        temp.unlink(missing_ok=True)


def main() -> int:
    repo = Path.cwd()
    source_path = repo / ".github/private/source.enc"
    output_path = repo / "out/result.enc"
    key_text = os.environ.get("BUILD_BUNDLE_KEY", "").strip()
    if len(key_text) != 64:
        print("BUILD_STATUS=ERROR missing_or_invalid_secret")
        return 1

    try:
        master = bytes.fromhex(key_text)
        if len(master) != 32:
            raise ValueError("invalid key length")
        encrypted = source_path.read_bytes()
        if len(encrypted) < 8 + 12 + 16 or encrypted[:8] != SOURCE_MAGIC:
            raise ValueError("source package format mismatch")
        plain = AESGCM(derive_key(master, SOURCE_LABEL)).decrypt(
            encrypted[8:20], encrypted[20:], SOURCE_AAD)

        with tempfile.TemporaryDirectory(prefix="generic-build-",
                                         dir=os.environ.get("RUNNER_TEMP")) as td:
            work = Path(td)
            safe_extract_source(plain, work)
            out_dir = work / "out"
            env = os.environ.copy()
            env["BUILD_OUTPUT_DIR"] = str(out_dir)
            private_log = work / "build_private.log"
            with private_log.open("wb") as log:
                proc = subprocess.run(
                    [sys.executable, str(work / "build.py")], cwd=work,
                    env=env, stdout=log, stderr=subprocess.STDOUT, check=False)
            if proc.returncode != 0:
                detail = private_log.read_text(encoding="utf-8", errors="replace")
                make_failure_artifact(master, output_path, detail or "Build entrypoint failed.")
                print("BUILD_STATUS=ERROR encrypted_diagnostics_ready")
                return 1

            required = ["manifest.json", "pool.bin", "engine.cpp", "config.py", "scan_local.py", "README.txt", "SHA256SUMS.txt"]
            for name in required:
                p = out_dir / name
                if not p.is_file() or p.stat().st_size == 0:
                    raise ValueError("build output missing required file: " + name)
            manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
            pool = manifest.get("pool", {})
            plaintext_out = make_tar([out_dir / name for name in required])
            write_sealed(master, output_path, plaintext_out)
            print("BUILD_STATUS=SUCCESS")
            print("POOL_RECORDS=" + str(pool.get("records", "unknown")))
            print("POOL_BYTES=" + str(pool.get("bytes", "unknown")))
            print("POOL_SHA256=" + str(pool.get("sha256", "unknown")))
            print("CONFIG_SHA256=" + str(pool.get("config_sha256", "unknown")))
            print("ARTIFACT=build-result")
            return 0
    except Exception as exc:
        try:
            detail = f"{type(exc).__name__}: {exc}"
            if "master" in locals() and len(master) == 32:
                make_failure_artifact(master, output_path, detail)
                print("BUILD_STATUS=ERROR encrypted_diagnostics_ready")
            else:
                print("BUILD_STATUS=ERROR")
        except Exception:
            print("BUILD_STATUS=ERROR")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
