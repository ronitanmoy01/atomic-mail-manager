"""Application paths and user-configurable settings."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

APP_NAME = "Atomic Mail Manager"
# Direct sign-in URL from the user's working login script (atomicmail.io redirects to it anyway).
DEFAULT_LOGIN_URL = "https://atomicmail.io/app/auth/sign-in"
CREDENTIAL_SERVICE = "atomic-mail-manager"
CSRF_COOKIE = "amm_csrf"


def default_data_dir() -> Path:
    """Runtime data (DB, settings, security, logs) lives in ~/.config/atomic-mail-manager on every OS."""
    env = os.environ.get("AMM_DATA_DIR")
    if env:
        return Path(env).expanduser().resolve()
    return Path.home() / ".config" / "atomic-mail-manager"


class AppPaths(BaseModel):
    data_dir: Path

    @property
    def db(self) -> Path:
        return self.data_dir / "amm.sqlite3"

    @property
    def settings(self) -> Path:
        return self.data_dir / "settings.json"

    @property
    def security(self) -> Path:
        return self.data_dir / "security.json"

    @property
    def states(self) -> Path:
        """Encrypted per-account browser state files (one small file per account)."""
        return self.data_dir / "browser_states"

    @property
    def profiles(self) -> Path:
        """Legacy per-account Chromium profile directories (old versions); removable from Settings."""
        return self.data_dir / "browser_profiles"

    @property
    def backups(self) -> Path:
        return self.data_dir / "backups"

    @property
    def logs(self) -> Path:
        return self.data_dir / "logs"

    def ensure(self) -> None:
        for p in (self.data_dir, self.states, self.backups, self.logs):
            p.mkdir(parents=True, exist_ok=True)


class Settings(BaseModel):
    app_name: str = APP_NAME
    theme: Literal["system", "light", "dark"] = "system"
    browser_executable: str = ""  # empty = Playwright's bundled Chromium
    browser_headless: bool = False
    login_url: str = DEFAULT_LOGIN_URL
    max_active_contexts: int = Field(default=3, ge=1, le=20)
    session_inactivity_timeout_min: int = Field(default=30, ge=1, le=1440)
    lock_timeout_min: int = Field(default=15, ge=0, le=1440)  # 0 disables auto-lock
    default_view: Literal["grid", "table"] = "grid"
    default_group: str = "Personal"
    backup_dir: str = ""  # empty = <data_dir>/backups
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"


def load_settings(path: Path) -> Settings:
    if path.exists():
        try:
            return Settings.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception:  # corrupt settings must never block startup
            pass
    return Settings()


def save_settings(path: Path, settings: Settings) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(settings.model_dump_json(indent=2), encoding="utf-8")
    tmp.replace(path)
