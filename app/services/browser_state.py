"""Encrypted per-account browser state: cookies, localStorage and IndexedDB, one Fernet file per profile id.

A shared Chromium process opens a throw-away, isolated BrowserContext per account and restores that
account's saved state (Playwright storage_state) when it opens. State files are encrypted with the same
master key as the credential vault and are written atomically. The file only ever contains ciphertext.

Playwright's storage_state does not include sessionStorage (it is per-tab); see README for that limit.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import secrets
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..security import MasterKey, restrict_dir
from .errors import BrowserError

STATE_FORMAT = "amm-browser-state"
STATE_VERSION = 1
STATE_SUFFIX = ".state"
LEGACY_PROFILES_DIRNAME = "browser_profiles"
PROFILE_ID_RE = re.compile(r"^account_\d{1,6}$")


def state_path(states_dir: Path, profile_id: str) -> Path:
    """The one state file for profile_id; rejects anything that is not an account_NNN profile id."""
    if not isinstance(profile_id, str) or not PROFILE_ID_RE.match(profile_id):
        raise BrowserError("Invalid profile id for browser state.")
    return states_dir / f"{profile_id}{STATE_SUFFIX}"


def delete_state_file(states_dir: Path, profile_id: str) -> bool:
    """Remove one account's state file. Best effort: a leftover file can never be reused (profile ids are never reused)."""
    try:
        path = state_path(states_dir, profile_id)
        path.unlink()
        return True
    except (BrowserError, FileNotFoundError):
        return False
    except OSError:
        return False


def _valid_state(state: Any) -> bool:
    if not isinstance(state, dict):
        return False
    cookies, origins = state.get("cookies", []), state.get("origins", [])
    return isinstance(cookies, list) and isinstance(origins, list)


class BrowserStateStore:
    """Encrypted, versioned, atomic, per-account storage for Playwright storage_state."""

    def __init__(self, states_dir: Path, master_key: MasterKey) -> None:
        self.states_dir = states_dir
        self._master_key = master_key
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock(self, profile_id: str) -> asyncio.Lock:
        lock = self._locks.get(profile_id)
        if lock is None:
            lock = self._locks[profile_id] = asyncio.Lock()
        return lock

    def path_for(self, profile_id: str) -> Path:
        return state_path(self.states_dir, profile_id)

    def exists(self, profile_id: str) -> bool:
        try:
            return self.path_for(profile_id).is_file()
        except BrowserError:
            return False

    def _read(self, path: Path, profile_id: str) -> dict[str, Any] | None:
        if not path.exists():
            return None
        reset_hint = "Reset the browser state for this account and sign in again."
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise BrowserError(f"Saved browser state for {profile_id} is damaged and could not be read. {reset_hint}") from None
        if not isinstance(envelope, dict) or envelope.get("format") != STATE_FORMAT:
            raise BrowserError(f"Saved browser state for {profile_id} is not an AMM browser state file. {reset_hint}")
        if envelope.get("version") != STATE_VERSION:
            raise BrowserError(f"Saved browser state for {profile_id} has an unsupported version. {reset_hint}")
        if envelope.get("profile_id") not in (None, profile_id):
            raise BrowserError(f"Saved browser state file {profile_id} belongs to a different profile. {reset_hint}")
        from cryptography.fernet import InvalidToken

        try:
            raw = self._master_key.fernet().decrypt(str(envelope.get("ciphertext") or "").encode("ascii"))
        except (InvalidToken, ValueError):
            raise BrowserError(
                f"Saved browser state for {profile_id} could not be decrypted (damaged file or a different master key). {reset_hint}"
            ) from None
        try:
            state = json.loads(raw.decode("utf-8"))
        except ValueError:
            raise BrowserError(f"Saved browser state for {profile_id} is damaged. {reset_hint}") from None
        if not _valid_state(state):
            raise BrowserError(f"Saved browser state for {profile_id} is damaged. {reset_hint}")
        return {"cookies": state.get("cookies", []), "origins": state.get("origins", [])}

    async def load(self, profile_id: str) -> dict[str, Any] | None:
        """Decrypt the saved storage_state for one account, or None when nothing is saved yet."""
        path = self.path_for(profile_id)
        async with self._lock(profile_id):
            return self._read(path, profile_id)

    async def save(self, profile_id: str, storage_state: dict[str, Any]) -> None:
        """Encrypt and atomically replace the state file for profile_id."""
        path = self.path_for(profile_id)
        if not _valid_state(storage_state):
            raise BrowserError(f"Browser state for {profile_id} is not a valid storage state.")
        payload = {"cookies": storage_state.get("cookies", []), "origins": storage_state.get("origins", [])}
        async with self._lock(profile_id):
            try:
                token = self._master_key.fernet().encrypt(
                    json.dumps(payload, separators=(",", ":")).encode("utf-8")
                ).decode("ascii")
                envelope = {
                    "format": STATE_FORMAT,
                    "version": STATE_VERSION,
                    "profile_id": profile_id,
                    "saved_at": datetime.now(UTC).isoformat(),
                    "ciphertext": token,
                }
                self.states_dir.mkdir(parents=True, exist_ok=True)
                restrict_dir(self.states_dir)
                tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
                try:
                    tmp.write_text(json.dumps(envelope), encoding="utf-8")
                    try:
                        tmp.chmod(0o600)
                    except OSError:
                        pass
                    os.replace(tmp, path)
                except OSError:
                    try:
                        tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise
            except BrowserError:
                raise
            except Exception as exc:  # key error, disk error: report it, never write a partial file
                raise BrowserError(
                    f"Could not save the browser state for {profile_id}: {type(exc).__name__}. The context was kept open."
                ) from None

    async def delete(self, profile_id: str) -> bool:
        """Delete only this account's state file."""
        path = self.path_for(profile_id)
        async with self._lock(profile_id):
            try:
                path.unlink()
                return True
            except FileNotFoundError:
                return False
            except OSError as exc:
                raise BrowserError(f"Could not delete the saved browser state for {profile_id}: {type(exc).__name__}") from None


def legacy_profiles_info(data_dir: Path) -> tuple[bool, int]:
    """(exists, total bytes) of the legacy browser_profiles directory, without following links."""
    root = data_dir / LEGACY_PROFILES_DIRNAME
    if not root.is_dir() or root.is_symlink():
        return False, 0
    total = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        for name in filenames:
            try:
                total += (Path(dirpath) / name).lstat().st_size
            except OSError:
                continue
    return True, total


def delete_legacy_profiles(data_dir: Path) -> bool:
    """Delete ONLY <data_dir>/browser_profiles (old per-account Chromium profiles), never anything else.

    Refuses symlinks/junctions or any target whose resolved parent is not the data directory itself.
    """
    base = data_dir.resolve()
    target = base / LEGACY_PROFILES_DIRNAME
    is_junction = getattr(target, "is_junction", lambda: False)()
    if target.is_symlink() or is_junction:
        raise BrowserError(
            f"Refusing to delete {target}: it is a link, not the legacy browser_profiles folder."
        )
    if target.parent.resolve() != base or target.name != LEGACY_PROFILES_DIRNAME:
        raise BrowserError("Refusing to delete: the path is not the legacy browser_profiles folder.")
    if not target.exists():
        return False
    if not target.is_dir():
        raise BrowserError(f"Refusing to delete {target}: it is not a directory.")
    shutil.rmtree(target)
    return True
