"""Encrypted backups of application data and stored credentials (Fernet, key wrapped by Windows DPAPI)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

from sqlalchemy.orm import Session

from ..models import Account, utcnow
from ..repositories import AccountRepository, GroupRepository
from ..security import MasterKey
from . import account_service, activity_service
from .credential_service import CredentialService
from .errors import ValidationError

BACKUP_FORMAT = "amm-backup"
BACKUP_VERSION = 1
BACKUP_SUFFIX = ".ammbak"


def _fernet(master_key: MasterKey):
    return master_key.fernet()


def build_payload(db: Session, credentials: CredentialService) -> dict:
    repo = AccountRepository(db)
    accounts = repo.all_for_export()
    payload = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "created_at": datetime.now(UTC).isoformat(),
        "groups": [{"name": g.name, "color": g.color} for g, _ in GroupRepository(db).list_with_counts()],
        "accounts": [
            {
                "email": a.email,
                "display_name": a.display_name,
                "description": a.description,
                "notes": a.notes,
                "group": a.group.name if a.group else "",
                "favorite": bool(a.favorite),
                "enabled": bool(a.enabled),
            }
            for a in accounts
        ],
        "credentials": {},
    }
    for a in accounts:
        if a.credential_ref:
            secret = credentials.get_password(a.credential_ref)
            if secret is not None:
                payload["credentials"][a.email] = secret
    return payload


def encrypt_backup(payload: dict, master_key: MasterKey) -> str:
    token = _fernet(master_key).encrypt(json.dumps(payload).encode("utf-8")).decode("ascii")
    envelope = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "created_at": payload.get("created_at", ""),
        "ciphertext": token,
    }
    return json.dumps(envelope, indent=2)


def decrypt_backup(content: str, master_key: MasterKey) -> dict:
    try:
        envelope = json.loads(content)
    except ValueError:
        raise ValidationError("This file is not an AMM backup.") from None
    if not isinstance(envelope, dict) or envelope.get("format") != BACKUP_FORMAT or not envelope.get("ciphertext"):
        raise ValidationError("This file is not an AMM backup.")
    if envelope.get("version") != BACKUP_VERSION:
        raise ValidationError("Unsupported backup version.")
    from cryptography.fernet import InvalidToken

    try:
        raw = _fernet(master_key).decrypt(envelope["ciphertext"].encode("ascii"))
    except (InvalidToken, ValueError):
        raise ValidationError(
            "Backup could not be decrypted. It was created with a different Windows user / master key."
        ) from None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except ValueError:
        raise ValidationError("Backup contents are damaged.") from None
    if not isinstance(payload, dict) or payload.get("format") != BACKUP_FORMAT:
        raise ValidationError("Backup contents are damaged.")
    return payload


def create_backup(db: Session, credentials: CredentialService, master_key: MasterKey, backup_dir: Path) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    payload = build_payload(db, credentials)
    text = encrypt_backup(payload, master_key)
    name = f"amm-backup-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S-%f')}{BACKUP_SUFFIX}"
    path = backup_dir / name
    path.write_text(text, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    activity_service.log(
        db,
        "backup_created",
        f"Created encrypted backup {name} ({len(payload['accounts'])} accounts, "
        f"{len(payload['credentials'])} credentials)",
    )
    return path


def restore_backup(db: Session, credentials: CredentialService, master_key: MasterKey, content: str) -> dict[str, int]:
    payload = decrypt_backup(content, master_key)
    repo = AccountRepository(db)
    groups = {g.name.lower(): g for g, _ in GroupRepository(db).list_with_counts()}
    for g in payload.get("groups", []):
        name = str(g.get("name", "")).strip()
        if name and name.lower() not in groups:
            groups[name.lower()] = account_service.ensure_group(db, name, str(g.get("color") or "#6366f1"))
    added = skipped = creds_added = 0
    secrets_by_email = payload.get("credentials", {}) if isinstance(payload.get("credentials"), dict) else {}
    for item in payload.get("accounts", []):
        if not isinstance(item, dict):
            continue
        email = account_service.normalize_email(str(item.get("email", "")))
        if not account_service.is_valid_email(email) or repo.get_by_email(email) is not None:
            skipped += 1
            continue
        group_name = str(item.get("group", "") or "").strip()
        group = groups.get(group_name.lower()) if group_name else None
        if group is None and group_name:
            try:
                group = account_service.ensure_group(db, group_name)
            except ValidationError:
                group = None
        form = SimpleNamespace(
            email=email,
            display_name=str(item.get("display_name", ""))[:120],
            description=str(item.get("description", ""))[:2000],
            notes=str(item.get("notes", ""))[:4000],
            group_id=str(group.id) if group else "",
            new_group="",
            favorite=bool(item.get("favorite")),
            enabled=bool(item.get("enabled", True)),
        )
        account = account_service.create_account(db, form, log_activity=False)
        added += 1
        password = secrets_by_email.get(email)
        if isinstance(password, str) and password:
            account_service.save_credential(db, account, password, credentials, log_activity=False)
            creds_added += 1
        if not account.last_activity_at:
            account.last_activity_at = utcnow()
    activity_service.log(
        db, "backup_restored", f"Restored {added} account(s), {creds_added} credential(s); skipped {skipped}"
    )
    return {"added": added, "skipped": skipped, "credentials_added": creds_added}


def list_backups(backup_dir: Path) -> list[dict]:
    if not backup_dir.exists():
        return []
    items = []
    for path in sorted(backup_dir.glob(f"*{BACKUP_SUFFIX}"), key=lambda p: p.name, reverse=True):
        try:
            stat = path.stat()
        except OSError:
            continue
        items.append({"name": path.name, "size": stat.st_size, "modified": datetime.fromtimestamp(stat.st_mtime, UTC)})
    return items


def read_backup(backup_dir: Path, name: str) -> str:
    safe = Path(name).name
    if not safe.endswith(BACKUP_SUFFIX) or safe != name:
        raise ValidationError("Invalid backup file name.")
    path = backup_dir / safe
    if not path.exists():
        raise ValidationError("Backup file not found.")
    return path.read_text(encoding="utf-8")


def account_email(account: Account) -> str:  # pragma: no cover - trivial accessor for templates/tests
    return account.email
