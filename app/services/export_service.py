"""Metadata export. Passwords, credential references and browser session data are never exported."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime

from ..models import Account

EXPORT_FIELDS = ("email", "display_name", "group", "description", "notes", "favorite")


def account_to_dict(account: Account) -> dict:
    return {
        "email": account.email,
        "display_name": account.display_name,
        "group": account.group.name if account.group else "",
        "description": account.description,
        "notes": account.notes,
        "favorite": bool(account.favorite),
    }


def accounts_to_csv(accounts: list[Account]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(EXPORT_FIELDS), lineterminator="\n")
    writer.writeheader()
    for account in accounts:
        writer.writerow(account_to_dict(account))
    return buf.getvalue()


def accounts_to_json(accounts: list[Account]) -> str:
    return json.dumps([account_to_dict(a) for a in accounts], indent=2, ensure_ascii=False)


def export_filename(ext: str) -> str:
    return f"atomicmail-accounts-{datetime.now(UTC).strftime('%Y%m%d-%H%M%S')}.{ext}"


def parse_ids(raw: str | None) -> list[int]:
    ids: list[int] = []
    for part in (raw or "").split(","):
        part = part.strip()
        if part.isdigit():
            ids.append(int(part))
    return ids
