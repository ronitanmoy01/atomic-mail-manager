"""Local secrets handling: OS-wrapped master key, PIN hashing, dashboard lock state."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.fernet import Fernet

_PBKDF2_ITERATIONS = 240_000
_CRYPTPROTECT_UI_FORBIDDEN = 0x01


def _dpapi(data: bytes, protect: bool) -> bytes | None:
    """Wrap/unwrap bytes with Windows DPAPI (current user). Returns None off-Windows or on failure."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class DataBlob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    buf = ctypes.create_string_buffer(data, len(data))
    blob_in = DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DataBlob()
    crypt32 = ctypes.windll.crypt32
    fn = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    ok = fn(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    )
    if not ok:
        return None
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(blob_out.pbData)


def restrict_dir(path: Path) -> None:
    """Best-effort: restrict a profile directory to the current user (Windows ACLs, chmod elsewhere)."""
    if sys.platform == "win32":
        import subprocess

        user = os.environ.get("USERNAME", "")
        if not user:
            return
        try:
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(OI)(CI)F"],
                check=False,
                capture_output=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        try:
            path.chmod(0o700)
        except OSError:
            pass


class MasterKey:
    """32-byte key for encrypted backups, wrapped with DPAPI on Windows, 0600 file elsewhere."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._key: bytes | None = None

    def get(self) -> bytes:
        if self._key is not None:
            return self._key
        if self._path.exists():
            doc = json.loads(self._path.read_text(encoding="utf-8"))
            raw = base64.b64decode(doc["data"])
            if doc.get("scheme") == "dpapi":
                unwrapped = _dpapi(raw, protect=False)
                if unwrapped is None or len(unwrapped) != 32:
                    raise RuntimeError("Master key could not be unwrapped for this Windows user")
                self._key = unwrapped
            else:
                self._key = raw
        else:
            key = secrets.token_bytes(32)
            wrapped = _dpapi(key, protect=True)
            doc = {"scheme": "dpapi", "data": base64.b64encode(wrapped if wrapped else key).decode()}
            if not wrapped:
                doc = {"scheme": "file", "data": base64.b64encode(key).decode()}
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(json.dumps(doc), encoding="utf-8")
            if not wrapped:
                try:
                    self._path.chmod(0o600)
                except OSError:
                    pass
            self._key = key
        return self._key

    def fernet(self) -> Fernet:
        return Fernet(base64.urlsafe_b64encode(self.get()))


def hash_pin(pin: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_pin(pin: str, stored: str) -> bool:
    try:
        algo, iters, salt_b64, hash_b64 = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        actual = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, int(iters))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


@dataclass
class SecurityConfig:
    pin_hash: str | None = None

    @classmethod
    def load(cls, path: Path) -> SecurityConfig:
        if path.exists():
            try:
                return cls(pin_hash=json.loads(path.read_text(encoding="utf-8")).get("pin_hash"))
            except Exception:
                pass
        return cls()

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"pin_hash": self.pin_hash}), encoding="utf-8")
        tmp.replace(path)


class LockManager:
    """Single-user dashboard lock; auto-locks after `timeout_min` minutes without requests."""

    def __init__(self, timeout_min: int = 15) -> None:
        self.timeout_min = timeout_min
        self.locked = False
        self._last_seen = time.monotonic()

    def touch(self) -> None:
        self._last_seen = time.monotonic()

    def maybe_auto_lock(self) -> bool:
        if self.timeout_min > 0 and not self.locked:
            if time.monotonic() - self._last_seen > self.timeout_min * 60:
                self.locked = True
        return self.locked

    def lock(self) -> None:
        self.locked = True

    def unlock(self) -> None:
        self.locked = False
        self.touch()
