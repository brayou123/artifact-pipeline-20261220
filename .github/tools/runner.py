#!/usr/bin/env python3
"""Public, target-agnostic Actions entrypoint. All private payloads stay encrypted."""
from __future__ import annotations
import base64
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
import traceback
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SOURCE_MAGIC = b"BLDSRC01"
REQUEST_MAGIC = b"BLDREQ01"
OUTPUT_MAGIC = b"BLDOUT01"
SOURCE_LABEL = b"BUILD_SOURCE_PACKAGE_V1"
REQUEST_LABEL = b"BUILD_REQUEST_PAYLOAD_V1"
OUTPUT_LABEL = b"BUILD_OUTPUT_ARTIFACT_V1"
SOURCE_AAD = b"generic protected source package v1"
REQUEST_AAD = b"generic protected build request v1"
OUTPUT_AAD = b"generic protected build output v1"
SOURCE_FILES = {"config.py", "convert_pool.py", "build_tame.py", "engine.cpp", "bbhash_build.cpp"}
OUTPUT_FILES = {"pool.mphf", "manifest.json", "config.json", "SHA256SUMS.txt"}


def derive(master: bytes, label: bytes) -> bytes:
    return hmac.new(master, label, hashlib.sha256).digest()


def safe_extract(blob: bytes, destination: Path, allowed: set[str]) -> None:
    seen: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
        for member in tf.getmembers():
            name = PurePosixPath(member.name)
            if (name.is_absolute() or ".." in name.parts or len(name.parts) != 1 or
                    not member.isfile() or name.name not in allowed or name.name in seen):
                raise ValueError("encrypted package contains an unexpected member")
            stream = tf.extractfile(member)
            if stream is None:
                raise ValueError("encrypted package member cannot be read")
            target = destination / name.name
            with target.open("xb") as out:
                shutil.copyfileobj(stream, out)
            target.chmod(0o600)
            seen.add(name.name)
    if seen != allowed:
        raise ValueError("encrypted package is incomplete")


def make_tar(paths: list[Path]) -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tf:
        for path in sorted(paths, key=lambda p: p.name):
            info = tf.gettarinfo(str(path), arcname=path.name)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            with path.open("rb") as src:
                tf.addfile(info, src)
    return data.getvalue()


def seal(master: bytes, plain: bytes) -> bytes:
    nonce = os.urandom(12)
    return OUTPUT_MAGIC + nonce + AESGCM(derive(master, OUTPUT_LABEL)).encrypt(nonce, plain, OUTPUT_AAD)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _EncryptingTarWriter:
    """Write-only adapter that streams TAR bytes directly through AES-GCM."""
    def __init__(self, raw, encryptor):
        self.raw = raw
        self.encryptor = encryptor
        self.position = 0

    def write(self, data):
        if not data:
            return 0
        encrypted = self.encryptor.update(data)
        if encrypted:
            self.raw.write(encrypted)
        self.position += len(data)
        return len(data)

    def tell(self):
        return self.position

    def flush(self):
        self.raw.flush()


def seal_tar_files(master: bytes, paths: list[Path], output_path: Path) -> None:
    """Create a plain TAR stream and encrypt it directly; no intermediate TAR copy."""
    nonce = os.urandom(12)
    encryptor = Cipher(algorithms.AES(derive(master, OUTPUT_LABEL)), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(OUTPUT_AAD)
    tmp = output_path.with_name(output_path.name + ".tmp")
    if output_path.exists() or tmp.exists():
        raise ValueError("refusing to overwrite encrypted build output")
    try:
        with tmp.open("xb") as raw:
            raw.write(OUTPUT_MAGIC + nonce)
            writer = _EncryptingTarWriter(raw, encryptor)
            with tarfile.open(fileobj=writer, mode="w|") as tf:
                for path in sorted(paths, key=lambda p: p.name):
                    if not path.is_file() or path.name in (".", ".."):
                        raise ValueError("build output contains a non-file")
                    info = tf.gettarinfo(str(path), arcname=path.name)
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = 0
                    with path.open("rb") as src:
                        tf.addfile(info, src)
            tail = encryptor.finalize()
            if tail:
                raw.write(tail)
            raw.write(encryptor.tag)
            raw.flush()
            os.fsync(raw.fileno())
        os.chmod(tmp, 0o600)
        tmp.replace(output_path)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def write_failure(master: bytes, out_path: Path, detail: str) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="private-diagnostic-") as td:
        p = Path(td) / "private-diagnostics.txt"
        p.write_text(detail[-200000:], encoding="utf-8", errors="replace")
        tmp = out_path.with_name(out_path.name + ".tmp")
        tmp.write_bytes(seal(master, make_tar([p])))
        os.chmod(tmp, 0o600)
        tmp.replace(out_path)


def main() -> int:
    repo = Path.cwd()
    out_path = repo / "out" / "bundle.enc"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    key_text = os.environ.get("BUILD_BUNDLE_KEY", "").strip()
    try:
        if len(key_text) != 64 or any(c not in "0123456789abcdefABCDEF" for c in key_text):
            print("BUILD_STATUS=ERROR invalid_secret")
            return 1
        master = bytes.fromhex(key_text)
        request_b64 = os.environ.get("BUILD_REQUEST", "")
        request_blob = base64.b64decode(request_b64, validate=True)
        if len(request_blob) < 8 + 12 + 16 or request_blob[:8] != REQUEST_MAGIC:
            raise ValueError("request envelope is invalid")
        config_bytes = AESGCM(derive(master, REQUEST_LABEL)).decrypt(
            request_blob[8:20], request_blob[20:], REQUEST_AAD)
        config_json = json.loads(config_bytes.decode("utf-8"))

        source_blob = (repo / ".github" / "private" / "source.enc").read_bytes()
        if len(source_blob) < 8 + 12 + 16 or source_blob[:8] != SOURCE_MAGIC:
            raise ValueError("private source envelope is invalid")
        source_bytes = AESGCM(derive(master, SOURCE_LABEL)).decrypt(
            source_blob[8:20], source_blob[20:], SOURCE_AAD)

        with tempfile.TemporaryDirectory(prefix="generic-build-") as td:
            work = Path(td)
            safe_extract(source_bytes, work, SOURCE_FILES)
            request_path = work / "request.json"
            request_path.write_text(json.dumps(config_json), encoding="utf-8")
            env = os.environ.copy()
            # The Tame builder never needs the encryption key or ciphertext.
            env.pop("BUILD_BUNDLE_KEY", None)
            env.pop("BUILD_REQUEST", None)
            env["BUILD_CONFIG_PATH"] = str(request_path)
            env["BUILD_OUTPUT_DIR"] = str(work / "out")
            env["PYTHONPATH"] = str(work) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
            log_path = work / "build.private.log"
            with log_path.open("wb") as build_log:
                proc = subprocess.run([sys.executable, str(work / "build_tame.py")], cwd=work,
                                      env=env, stdout=build_log, stderr=subprocess.STDOUT,
                                      check=False)
            if proc.returncode != 0:
                detail = log_path.read_text(encoding="utf-8", errors="replace")
                write_failure(master, out_path, detail or "Build entrypoint failed")
                print("BUILD_STATUS=ERROR encrypted_diagnostics_ready")
                return 1
            built = work / "out"
            paths = [built / name for name in sorted(OUTPUT_FILES)]
            for p in paths:
                if not p.is_file() or p.stat().st_size == 0:
                    raise ValueError("build output is incomplete")
            manifest = json.loads((built / "manifest.json").read_text(encoding="utf-8"))
            index_meta = manifest.get("index", {})
            expected_sha = index_meta.get("sha256")
            actual_sha = sha256_file(built / "pool.mphf")
            index_bytes = (built / "pool.mphf").stat().st_size
            if (not expected_sha or not hmac.compare_digest(expected_sha, actual_sha) or
                    int(index_meta.get("bytes", -1)) != index_bytes or
                    manifest.get("format") != "KDPMPH01-BBHASH"):
                raise ValueError("output MPHF hash/format mismatch")
            with (built / "pool.mphf").open("rb") as stream:
                header = stream.read(256)
            if (len(header) != 256 or header[:8] != b"KDPMPH01" or
                    int.from_bytes(header[8:12], "little") != 2 or
                    int.from_bytes(header[20:24], "little") != 2 or
                    int.from_bytes(header[225:233], "little") != index_bytes):
                raise ValueError("output MPHF header/file length mismatch")
            output_free = shutil.disk_usage(out_path.parent).free
            output_reserve = 512 * 1024 * 1024
            if output_free < index_bytes + output_reserve:
                raise OSError(
                    f"encrypted artifact output needs about {index_bytes + output_reserve} free bytes; "
                    f"output filesystem has {output_free}."
                )
            seal_tar_files(master, paths, out_path)
            # Keep public Actions logs intentionally generic. Detailed pool and
            # index metrics remain inside the authenticated encrypted artifact.
            print("BUILD_STATUS=SUCCESS")
            print("ARTIFACT=build-output")
            return 0
    except Exception:
        detail = traceback.format_exc()
        if len(key_text) == 64:
            try:
                master = bytes.fromhex(key_text)
                write_failure(master, out_path, detail)
                print("BUILD_STATUS=ERROR encrypted_diagnostics_ready")
            except Exception:
                print("BUILD_STATUS=ERROR")
        else:
            print("BUILD_STATUS=ERROR")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
