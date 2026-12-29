"""Settings form model mirroring app.config.Settings."""

from __future__ import annotations

from pydantic import BaseModel, Field

from ..config import DEFAULT_LOGIN_URL


class SettingsForm(BaseModel):
    app_name: str = "Atomic Mail Manager"
    theme: str = "system"
    browser_executable: str = ""
    browser_headless: bool = False
    login_url: str = DEFAULT_LOGIN_URL
    max_active_contexts: int = Field(default=3, ge=1, le=20)
    session_inactivity_timeout_min: int = Field(default=30, ge=1, le=1440)
    lock_timeout_min: int = Field(default=15, ge=0, le=1440)
    default_view: str = "grid"
    default_group: str = "Personal"
    backup_dir: str = ""
    log_level: str = "INFO"
