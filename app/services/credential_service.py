"""Password storage: Fernet-encrypted local vault under the data directory (never the OS credential manager)."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from ..security import MasterKey

log = logging.getLogger(__name__)


class LocalVault:
    """Fernet-encrypted key/value file. The key is master.key in the data directory."""

    def __init__(self, path: Path, master_key: MasterKey) -> None:
        self._path = path
        self._master_key = master_key
        self._fernet: Fernet | None = None

    def _data(self) -> dict[str, str]:
        if not self._path.exists():
            return {}
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return raw if isinstance(raw, dict) else {}

    def _f(self) -> Fernet:
        if self._fernet is None:
            self._fernet = self._master_key.fernet()
        return self._fernet

    def _write(self, data: dict[str, str]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data), encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        tmp.replace(self._path)

    def set(self, ref: str, secret: str) -> None:
        data = self._data()
        data[ref] = self._f().encrypt(secret.encode("utf-8")).decode("ascii")
        self._write(data)

    def get(self, ref: str) -> str | None:
        token = self._data().get(ref)
        if token is None:
            return None
        try:
            return self._f().decrypt(token.encode("ascii")).decode("utf-8")
        except (InvalidToken, ValueError):
            return None

    def delete(self, ref: str) -> None:
        data = self._data()
        if data.pop(ref, None) is not None:
            self._write(data)


class CredentialService:
    """Stores each password under an opaque reference. Passwords never touch SQLite or logs.

    The encrypted local vault is the default store. `backend` is an optional injected store (tests only);
    it speaks a keyring-like set_password/get_password/delete_password interface.
    """

    def __init__(self, service_name: str, vault: LocalVault | None = None, backend: object | None = None) -> None:
        self.service_name = service_name
        self._vault = vault
        self._backend = backend

    def set_password(self, ref: str, password: str) -> None:
        stored_in_backend = False
        if self._backend is not None:
            try:
                self._backend.set_password(self.service_name, ref, password)
                stored_in_backend = True
            except Exception as exc:
                log.warning("Credential backend unavailable (%s); using encrypted local vault", type(exc).__name__)
        if stored_in_backend:
            if self._vault is not None:
                self._vault.delete(ref)  # drop any stale vault copy
            return
        if self._vault is None:
            raise RuntimeError("No secure credential store is available")
        self._vault.set(ref, password)

    def get_password(self, ref: str) -> str | None:
        value = None
        if self._backend is not None:
            try:
                value = self._backend.get_password(self.service_name, ref)
            except Exception:
                value = None
        if value is None and self._vault is not None:
            value = self._vault.get(ref)
        return value

    def has_password(self, ref: str) -> bool:
        return bool(ref) and self.get_password(ref) is not None

    def delete_password(self, ref: str) -> None:
        if self._backend is not None:
            try:
                self._backend.delete_password(self.service_name, ref)
            except Exception:
                pass  # not present, or backend unavailable
        if self._vault is not None:
            self._vault.delete(ref)
