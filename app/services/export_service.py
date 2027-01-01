"""Account export in CSV, JSON and TXT, including stored passwords for the confirmed download.

Passwords are only read from the credential vault here, at download time; the export preview shows whether a
password exists but never its value, and nothing here logs or stores a password.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime

from ..models import Account

EXPORT_FIELDS = ("email", "password", "display_name", "group", "description", "notes", "favorite")
EXPORT_FORMATS = ("csv", "json", "txt")


def parse_format(raw: str | None) -> str:
    fmt = (raw or "csv").strip().lower()
    return fmt if fmt in EXPORT_FORMATS else "csv"


def password_for(account: Account, credentials) -> str:
    """The stored password for an account ('' when none is stored); read-only, never logged."""
    if not account.credential_ref:
        return ""
    return credentials.get_password(account.credential_ref) or ""


def account_to_dict(account: Account, password: str = "") -> dict:
    return {
        "email": account.email,
        "password": password,
        "display_name": account.display_name,
        "group": account.group.name if account.group else "",
        "description": account.description,
        "notes": account.notes,
        "favorite": bool(account.favorite),
    }


def _password(passwords: dict[int, str] | None, account: Account) -> str:
    return (passwords or {}).get(account.id, "") or ""


def accounts_to_csv(accounts: list[Account], passwords: dict[int, str] | None = None) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(EXPORT_FIELDS), lineterminator="\n")
    writer.writeheader()
    for account in accounts:
        writer.writerow(account_to_dict(account, _password(passwords, account)))
    return buf.getvalue()


def accounts_to_json(accounts: list[Account], passwords: dict[int, str] | None = None) -> str:
    return json.dumps(
        [account_to_dict(a, _password(passwords, a)) for a in accounts], indent=2, ensure_ascii=False
    )


def accounts_to_txt(accounts: list[Account], passwords: dict[int, str] | None = None) -> str:
    """One account per line: 'email password' (or just 'email' when no password is stored) — the import format."""
    lines = []
    for account in accounts:
        password = _password(passwords, account)
        lines.append(f"{account.email} {password}" if password else account.email)
    return "\n".join(lines) + ("\n" if lines else "")


def export_filename(ext: str) -> str:
    return f"atomicmail-accounts-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}.{ext}"


def parse_ids(raw: str | None) -> list[int]:
    ids: list[int] = []
    for part in (raw or "").split(","):
        part = part.strip()
        if part.isdigit():
            ids.append(int(part))
    return ids
