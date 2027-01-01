"""Account and group CRUD with validation. No password ever enters this module."""

from __future__ import annotations

import re
import secrets
from pathlib import Path

from sqlalchemy.orm import Session

from ..models import Account, AccountStatus, Group, utcnow
from ..repositories import AccountFilter, AccountRepository, GroupRepository
from . import activity_service
from .browser_state import delete_state_file
from .credential_service import CredentialService
from .errors import DuplicateAccountError, NotFoundError, ValidationError

_EMAIL_LOCAL = re.compile(r"^[a-z0-9](?:[a-z0-9._%+'-]{0,62}[a-z0-9])?$")
_EMAIL_DOMAIN = "atomicmail.io"


def normalize_email(raw: str) -> str:
    return (raw or "").strip().lower()


def is_valid_email(email: str) -> bool:
    if "@" not in email:
        return False
    local, _, domain = email.partition("@")
    if domain != _EMAIL_DOMAIN or ".." in local:
        return False
    return bool(_EMAIL_LOCAL.match(local))


def clean_group_name(raw: str) -> str:
    name = " ".join((raw or "").split())
    if not name:
        raise ValidationError("Group name cannot be empty.")
    if len(name) > 80:
        raise ValidationError("Group name must be 80 characters or fewer.")
    if any(ord(c) < 32 for c in name):
        raise ValidationError("Group name contains invalid characters.")
    return name


def ensure_group(db: Session, name: str, color: str | None = None, *, create: bool = True) -> Group | None:
    name = clean_group_name(name)
    repo = GroupRepository(db)
    group = repo.by_name(name)
    if group is None and create:
        group = repo.add(Group(name=name, color=color or "#6366f1"))
    return group


def ensure_default_groups(db: Session, names: tuple[str, ...]) -> None:
    if not GroupRepository(db).list_with_counts():
        colors = {
            "Personal": "#6366f1",
            "Work": "#0ea5e9",
            "Important": "#f59e0b",
            "Testing": "#10b981",
            "Other": "#64748b",
        }
        for i, name in enumerate(names):
            GroupRepository(db).add(Group(name=name, color=colors.get(name, f"hsl({(i * 67) % 360} 70% 55%)")))


def _resolve_group(db: Session, form, default_group: str | None) -> Group | None:
    new_group = (getattr(form, "new_group", "") or "").strip()
    if new_group:
        return ensure_group(db, new_group)
    raw_id = getattr(form, "group_id", "")
    if raw_id not in ("", None):
        try:
            gid = int(raw_id)
        except (TypeError, ValueError):
            raise ValidationError("Invalid group.") from None
        group = GroupRepository(db).get(gid)
        if group is None:
            raise ValidationError("Selected group no longer exists.")
        return group
    if default_group:
        return ensure_group(db, default_group)
    return None


def _duplicate_first(db: Session, form, ignore_id: int | None = None) -> None:
    """A padded copy of an existing address is a duplicate, not a malformed new email."""
    normalized = normalize_email(str(getattr(form, "email", "") or ""))
    if is_valid_email(normalized):
        existing = AccountRepository(db).get_by_email(normalized)
        if existing is not None and existing.id != ignore_id:
            raise DuplicateAccountError(normalized)


def _validate_form(form) -> str:
    raw = str(getattr(form, "email", "") or "")
    # Surrounding whitespace means a paste/typo; only the exact address is accepted (web forms trim first).
    if raw != raw.strip() or not is_valid_email(normalize_email(raw)):
        raise ValidationError("Enter a valid @atomicmail.io email address.")
    email = normalize_email(raw)
    if len(form.display_name or "") > 120:
        raise ValidationError("Display name must be 120 characters or fewer.")
    if len(form.description or "") > 2000 or len(form.notes or "") > 4000:
        raise ValidationError("Description or notes are too long.")
    return email


def create_account(
    db: Session,
    form,
    *,
    default_group: str | None = None,
    log_activity: bool = True,
) -> Account:
    _duplicate_first(db, form)
    email = _validate_form(form)
    repo = AccountRepository(db)
    if repo.get_by_email(email) is not None:
        raise DuplicateAccountError(email)
    group = _resolve_group(db, form, default_group)
    seq = repo.next_profile_seq()
    account = Account(
        email=email,
        display_name=(form.display_name or "").strip(),
        description=(form.description or "").strip(),
        notes=(form.notes or "").strip(),
        group_id=group.id if group else None,
        favorite=bool(form.favorite),
        enabled=bool(form.enabled),
        status=AccountStatus.SAVED.value,
        profile_seq=seq,
        profile_id=f"account_{seq:03d}",
    )
    repo.add(account)
    if log_activity:
        activity_service.log(db, "account_added", f"Added {email}", account=account)
    return account


def update_account(db: Session, account: Account, form, *, default_group: str | None = None) -> Account:
    _duplicate_first(db, form, ignore_id=account.id)
    email = _validate_form(form)
    repo = AccountRepository(db)
    existing = repo.get_by_email(email)
    if existing is not None and existing.id != account.id:
        raise DuplicateAccountError(email)
    account.email = email
    account.display_name = (form.display_name or "").strip()
    account.description = (form.description or "").strip()
    account.notes = (form.notes or "").strip()
    account.favorite = bool(form.favorite)
    was_enabled = account.enabled
    account.enabled = bool(form.enabled)
    group = _resolve_group(db, form, default_group if not account.group_id else None)
    account.group_id = group.id if group else None
    account.updated_at = utcnow()
    activity_service.log(db, "account_updated", f"Updated {email}", account=account)
    if was_enabled != account.enabled:
        activity_service.log(
            db,
            "account_enabled" if account.enabled else "account_disabled",
            f"{'Enabled' if account.enabled else 'Disabled'} {email}",
            account=account,
        )
    return account


def delete_account(db: Session, account: Account, credentials: CredentialService, states_dir: Path | None = None) -> None:
    """Delete the row, its stored credential and this account's encrypted browser state file only."""
    account_id, email, profile_id = account.id, account.email, account.profile_id
    had_credential = bool(account.credential_ref)
    if account.credential_ref:
        try:
            credentials.delete_password(account.credential_ref)
        except Exception:  # credential cleanup must not block account deletion
            pass
    account.credential_ref = None
    activity_service.log(db, "account_deleted", f"Deleted {email}", account=account)
    if had_credential:
        activity_service.log(
            db, "credential_deleted", f"Deleted stored credential for {email}", account_id=account_id, email=email
        )
    AccountRepository(db).delete(account)
    if states_dir is not None:
        delete_state_file(states_dir, profile_id)


def get_account(db: Session, account_id: int) -> Account:
    account = AccountRepository(db).get(account_id)
    if account is None:
        raise NotFoundError("Account not found.")
    return account


def set_status(account: Account, status: AccountStatus, detail: str = "") -> None:
    account.status = status.value
    account.status_detail = (detail or "")[:240]
    account.updated_at = utcnow()


def set_group(db: Session, accounts: list[Account], group: Group | None) -> None:
    for account in accounts:
        account.group_id = group.id if group else None
        account.updated_at = utcnow()


def bulk_set_enabled(db: Session, accounts: list[Account], enabled: bool) -> None:
    for account in accounts:
        if account.enabled != enabled:
            account.enabled = enabled
            account.updated_at = utcnow()
            activity_service.log(
                db,
                "account_enabled" if enabled else "account_disabled",
                f"{'Enabled' if enabled else 'Disabled'} {account.email}",
                account=account,
            )


def bulk_set_favorite(accounts: list[Account], favorite: bool) -> None:
    for account in accounts:
        account.favorite = favorite
        account.updated_at = utcnow()


def save_credential(
    db: Session,
    account: Account,
    password: str,
    credentials: CredentialService,
    *,
    log_activity: bool = True,
) -> None:
    """Store a password in the credential backend under an opaque reference. Never logs it."""
    if not password:
        raise ValidationError("Password cannot be empty.")
    ref = account.credential_ref or secrets.token_hex(16)
    credentials.set_password(ref, password)  # only link the ref once the vault actually stored the password
    account.credential_ref = ref
    account.updated_at = utcnow()
    # Make the row and its credential link visible inside this session so an immediate sign-in in the same
    # request reads the committed state, not a stale cached object. Never logs the password.
    db.flush()
    account.updated_at = utcnow()
    if log_activity:
        activity_service.log(db, "credential_saved", f"Stored credential for {account.email}", account=account)


def delete_credential(db: Session, account: Account, credentials: CredentialService) -> None:
    if account.credential_ref:
        credentials.delete_password(account.credential_ref)
        account.credential_ref = None
        account.updated_at = utcnow()
        activity_service.log(
            db, "credential_deleted", f"Deleted stored credential for {account.email}", account=account
        )


def list_accounts(db: Session, f: AccountFilter) -> tuple[list[Account], int]:
    return AccountRepository(db).list(f)
