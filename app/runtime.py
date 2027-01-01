"""Shared application state created once per app instance (and re-created per test)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from .config import CREDENTIAL_SERVICE, AppPaths, Settings, save_settings
from .db import init_db, make_engine, make_session_factory
from .security import LockManager, MasterKey, SecurityConfig
from .services.account_service import ensure_default_groups
from .services.activity_service import EVENTS
from .services.backup_service import list_backups
from .services.browser_service import BrowserService
from .services.browser_state import BrowserStateStore
from .services.credential_service import CredentialService, LocalVault
from .services.import_service import PendingImports

DEFAULT_GROUP_NAMES = ("Personal", "Work", "Important", "Testing", "Other")


@dataclass
class AppState:
    paths: AppPaths
    settings: Settings
    engine: Engine
    sessions: sessionmaker[Session]
    credentials: CredentialService
    master_key: MasterKey
    browser: BrowserService
    lock: LockManager
    security: SecurityConfig
    pending_imports: PendingImports
    events: dict[str, str] = field(default_factory=lambda: dict(EVENTS))

    @property
    def backup_dir(self) -> Path:
        custom = self.settings.backup_dir.strip()
        return Path(custom).expanduser() if custom else self.paths.backups

    def backups(self) -> list[dict]:
        return list_backups(self.backup_dir)

    def save_settings(self, settings: Settings) -> None:
        self.settings = settings
        save_settings(self.paths.settings, settings)
        self.browser.update_settings(settings)
        self.lock.timeout_min = settings.lock_timeout_min

    def save_security(self) -> None:
        self.security.save(self.paths.security)


def build_state(
    data_dir: Path,
    settings: Settings,
    *,
    browser_factory=None,
    credential_backend=None,
) -> AppState:
    paths = AppPaths(data_dir=data_dir)
    paths.ensure()
    engine = make_engine(paths.db)
    init_db(engine)
    sessions = make_session_factory(engine)
    master_key = MasterKey(paths.data_dir / "master.key")
    vault = LocalVault(paths.data_dir / "credentials.vault", master_key)
    credentials = CredentialService(CREDENTIAL_SERVICE, vault=vault, backend=credential_backend)
    states = BrowserStateStore(paths.states, master_key)
    browser = BrowserService(states, settings, playwright_factory=browser_factory)
    security = SecurityConfig.load(paths.security)
    lock = LockManager(settings.lock_timeout_min)
    lock.locked = security.pin_hash is not None  # a configured PIN means the dashboard starts locked
    state = AppState(
        paths=paths,
        settings=settings,
        engine=engine,
        sessions=sessions,
        credentials=credentials,
        master_key=master_key,
        browser=browser,
        lock=lock,
        security=security,
        pending_imports=PendingImports(),
    )
    with sessions() as db:
        ensure_default_groups(db, DEFAULT_GROUP_NAMES)
        db.commit()
    return state
