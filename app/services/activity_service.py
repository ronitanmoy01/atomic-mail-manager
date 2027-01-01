"""Non-sensitive activity log. Never pass passwords, cookies or tokens here."""

from __future__ import annotations

from sqlalchemy.orm import Session

from ..models import Account, ActivityLog
from ..repositories import ActivityRepository

# event key -> human label (also the UI filter list)
EVENTS: dict[str, str] = {
    "account_added": "Account added",
    "account_updated": "Account updated",
    "account_deleted": "Account deleted",
    "account_enabled": "Account enabled",
    "account_disabled": "Account disabled",
    "login_initiated": "Login initiated",
    "login_completed": "Login completed",
    "login_failed": "Login failed",
    "login_auto_started": "Automatic sign-in started",
    "login_auto_paused": "Automatic sign-in paused for CAPTCHA / MFA or an unexpected page",
    "login_auto_unconfirmed": "Automatic sign-in not confirmed",
    "session_expired": "Session expired",
    "browser_opened": "Browser opened",
    "browser_closed": "Browser closed",
    "browser_state_failed": "Browser state save failed",
    "profiles_cleanup": "Legacy browser profiles deleted",
    "credential_saved": "Credential saved",
    "credential_deleted": "Credential deleted",
    "accounts_imported": "Import completed",
    "accounts_exported": "Export completed",
    "backup_created": "Backup created",
    "backup_restored": "Backup restored",
    "profile_reset": "Browser profile reset",
    "settings_updated": "Settings updated",
    "pin_changed": "PIN changed",
    "dashboard_locked": "Dashboard locked",
    "dashboard_unlocked": "Dashboard unlocked",
}


def log(
    db: Session,
    event: str,
    message: str = "",
    *,
    account: Account | None = None,
    account_id: int | None = None,
    email: str | None = None,
    level: str = "info",
) -> ActivityLog:
    entry = ActivityLog(
        event=event,
        message=(message or "")[:400],
        level=level,
        account_id=account.id if account is not None else account_id,
        email=account.email if account is not None else email,
    )
    return ActivityRepository(db).add(entry)


def list_activity(
    db: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    account_id: int | None = None,
    event: str = "",
) -> tuple[list[ActivityLog], int]:
    return ActivityRepository(db).list(limit=limit, offset=offset, account_id=account_id, event=event)
