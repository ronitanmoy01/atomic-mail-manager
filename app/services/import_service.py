"""Validated CSV/TXT/JSON import for accounts (with optional passwords). Passwords are never logged or echoed."""

from __future__ import annotations

import csv
import io
import json
import secrets
import time
from dataclasses import asdict, dataclass, field
from types import SimpleNamespace

from sqlalchemy.orm import Session

from ..models import Account
from ..repositories import AccountRepository
from . import account_service, activity_service
from .credential_service import CredentialService
from .errors import ValidationError

MAX_IMPORT_BYTES = 2_000_000
MAX_ROWS = 5000


@dataclass
class ImportRow:
    row: int
    email: str
    display_name: str = ""
    group: str = ""
    description: str = ""
    notes: str = ""
    favorite: bool = False
    action: str = "new"  # new | exists | duplicate | invalid
    message: str = ""


@dataclass
class ImportPreview:
    kind: str  # accounts | credentials
    fmt: str
    rows: list[dict] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    new_groups: list[str] = field(default_factory=list)
    password_count: int = 0  # accounts preview only: rows that will also get a password stored


class PendingImports:
    """Keeps uploaded import text in server memory between preview and confirm (never written to disk)."""

    TTL_SECONDS = 900
    MAX_ITEMS = 20

    def __init__(self) -> None:
        self._items: dict[str, tuple[float, str, str]] = {}

    def _purge(self) -> None:
        now = time.time()
        for key in [k for k, (ts, _, _) in self._items.items() if now - ts > self.TTL_SECONDS]:
            self._items.pop(key, None)
        while len(self._items) >= self.MAX_ITEMS:
            self._items.pop(min(self._items, key=lambda k: self._items[k][0]))

    def put(self, kind: str, content: str) -> str:
        self._purge()
        token = secrets.token_urlsafe(16)
        self._items[token] = (time.time(), kind, content)
        return token

    def pop(self, token: str, kind: str) -> str | None:
        item = self._items.pop((token or "").strip(), None)
        if item is None or time.time() - item[0] > self.TTL_SECONDS or item[1] != kind:
            return None
        return item[2]


def _decode(content: bytes) -> str:
    if len(content) > MAX_IMPORT_BYTES:
        raise ValidationError(f"File is too large (limit {MAX_IMPORT_BYTES // 1000} KB).")
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValidationError("File must be UTF-8 encoded text.") from None
    return text


def _looks_like_txt(content: str) -> bool:
    """True when the first non-empty line starts with an email address: 'email password [ignored words]'."""
    for line in content.lstrip("\ufeff").splitlines():
        tokens = line.split()
        if tokens:
            return "@" in tokens[0] and "," not in tokens[0]
    return False


def _fmt_from_name(filename: str, content: str) -> str:
    name = (filename or "").lower()
    if name.endswith(".json"):
        return "json"
    if name.endswith(".csv"):
        return "csv"
    if content.lstrip().startswith(("[", "{")):
        return "json"
    if (name.endswith(".txt") or not name) and _looks_like_txt(content):
        return "txt"
    return "csv"


def _records(content: str, fmt: str) -> list[tuple[int, dict]]:
    """Returns (row_number, lower-cased key -> stripped value)."""
    out: list[tuple[int, dict]] = []
    if fmt == "txt":
        # One account per line: 'email [password [anything else]]'.
        # Anything after the password is dropped here and never kept, stored, shown or logged.
        for i, line in enumerate(content.lstrip("\ufeff").splitlines(), start=1):
            tokens = line.split()
            if not tokens:
                continue
            if len(out) >= MAX_ROWS:
                raise ValidationError(f"Too many rows (limit {MAX_ROWS}).")
            rec = {"email": tokens[0], "password": tokens[1] if len(tokens) > 1 else ""}
            if len(tokens) > 2:
                rec["_extra"] = "1"
            out.append((i, rec))
        return out
    if fmt == "json":
        try:
            data = json.loads(content)
        except ValueError:
            raise ValidationError("Invalid JSON file.") from None
        if isinstance(data, dict):
            data = data.get("accounts", [])
        if not isinstance(data, list):
            raise ValidationError('JSON must be a list or an object with a "accounts" list.')
        if len(data) > MAX_ROWS:
            raise ValidationError(f"Too many rows (limit {MAX_ROWS}).")
        for i, item in enumerate(data, start=1):
            if isinstance(item, str):
                # A list of plain strings: the same "email [password …]" line format as TXT.
                tokens = item.split()
                if not tokens:
                    continue
                rec = {"email": tokens[0], "password": tokens[1] if len(tokens) > 1 else ""}
                if len(tokens) > 2:
                    rec["_extra"] = "1"
                out.append((i, rec))
                continue
            if not isinstance(item, dict):
                raise ValidationError(f"Row {i} is not an object.")
            clean = {}
            for k, v in item.items():
                if isinstance(v, bool):
                    clean[str(k).strip().lower()] = "true" if v else "false"
                elif isinstance(v, (str, int, float)):
                    clean[str(k).strip().lower()] = str(v).strip()
            out.append((i, clean))
        return out
    if fmt == "csv":
        reader = csv.DictReader(io.StringIO(content.lstrip("\ufeff")))
        if not reader.fieldnames:
            raise ValidationError("CSV file is empty or has no header row.")
        fields = [f.strip().lower() for f in reader.fieldnames if f]
        for i, raw in enumerate(reader, start=2):
            if i - 1 > MAX_ROWS:
                raise ValidationError(f"Too many rows (limit {MAX_ROWS}).")
            clean = {k.strip().lower(): (v or "").strip() for k, v in raw.items() if k and isinstance(v, str)}
            out.append((i, clean))
        if not out and not fields:
            raise ValidationError("CSV file has no columns.")
        return out
    raise ValidationError("Unsupported file type. Use .csv, .txt or .json.")


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "y", "on")


def _merge_credentials(records: list[tuple[int, dict]]) -> dict[str, str]:
    """Passwords from rows with a password column/token, first non-empty one per valid email.
    Passwords are never kept past the request."""
    out: dict[str, str] = {}
    for _, rec in records:
        password = rec.get("password", "")
        if not password or len(password) > 1024:
            continue
        email = account_service.normalize_email(rec.get("email", ""))
        if not email or not account_service.is_valid_email(email) or email in out:
            continue
        out[email] = password
    return out


def _account_rows(records: list[tuple[int, dict]], passwords: dict[str, str]) -> list[ImportRow]:
    rows: list[ImportRow] = []
    seen: set[str] = set()
    for number, rec in records:
        email = account_service.normalize_email(rec.get("email", ""))
        row = ImportRow(
            row=number,
            email=email,
            display_name=rec.get("display_name", "") or rec.get("name", ""),
            group=rec.get("group", "") or rec.get("groups", ""),
            description=rec.get("description", ""),
            notes=rec.get("notes", ""),
            favorite=_truthy(rec.get("favorite", "")),
        )
        if not email:
            row.action, row.message = "invalid", "Missing email address"
        elif not account_service.is_valid_email(email):
            row.action, row.message = "invalid", "Not a valid @atomicmail.io address"
        elif len(row.display_name) > 120:
            row.action, row.message = "invalid", "Display name is longer than 120 characters"
        elif len(row.description) > 2000 or len(row.notes) > 4000:
            row.action, row.message = "invalid", "Description or notes are too long"
        elif email in seen:
            row.action, row.message = "duplicate", "Duplicate email within this file"
        else:
            seen.add(email)
            if row.group:
                try:
                    row.group = account_service.clean_group_name(row.group)
                except ValidationError:
                    row.action, row.message = "invalid", "Invalid group name"
            if email in passwords:
                # Only a flag: the password itself is never shown or logged.
                row.message = "Password will be stored in the encrypted vault, then Auto sign in starts"
        rows.append(row)
    return rows


def parse_accounts(content: str, fmt: str) -> list[ImportRow]:
    records = _records(content, fmt)
    if not records:
        raise ValidationError("No account rows found in the file.")
    if not any("email" in rec for _, rec in records):
        raise ValidationError("Each row needs an 'email' field (CSV files need an 'email' column).")
    return _account_rows(records, _merge_credentials(records))


def preview_accounts(db: Session, content: str, fmt: str) -> ImportPreview:
    rows = parse_accounts(content, fmt)
    records = _records(content, fmt)
    passwords = _merge_credentials(records)
    repo = AccountRepository(db)
    counts = {"new": 0, "exists": 0, "duplicate": 0, "invalid": 0, "total": len(rows)}
    new_groups: list[str] = []
    for row in rows:
        if row.action == "new":
            existing = repo.get_by_email(row.email)
            if existing is not None:
                row.action, row.message = "exists", "Already saved — will be skipped"
            else:
                if row.group and row.group.lower() not in {g.lower() for g in new_groups}:
                    from ..repositories import GroupRepository

                    if GroupRepository(db).by_name(row.group) is None:
                        new_groups.append(row.group)
        elif row.action == "invalid" and row.email in passwords and not row.message.startswith("Duplicate"):
            row.message = "Invalid email address — its password is ignored too"
        counts[row.action] += 1
    return ImportPreview(
        kind="accounts",
        fmt=fmt,
        rows=[asdict(r) for r in rows],
        counts=counts,
        new_groups=new_groups,
        # Only new rows get their password stored; existing rows are skipped and keep their stored password.
        password_count=sum(1 for r in rows if r.email in passwords and r.action == "new"),
    )


def _create_from_row(db: Session, row: dict, default_group: str | None) -> Account:
    form = SimpleNamespace(
        email=row["email"],
        display_name=row["display_name"],
        description=row["description"],
        notes=row["notes"],
        group_id="",
        new_group=row["group"],
        favorite=row["favorite"],
        enabled=True,
    )
    # Rows without a group go to the default group, exactly like adding one account from the form.
    return account_service.create_account(db, form, default_group=default_group, log_activity=False)


def apply_accounts_import(
    db: Session,
    content: str,
    fmt: str,
    credentials: CredentialService | None = None,
    *,
    default_group: str | None = None,
) -> dict[str, object]:
    """Create the new accounts; with `credentials`, also store each row's password and report saved/failed.

    Existing accounts keep their details and their stored password untouched.
    `sign_in_ids` lists the new accounts that got a password stored (for Auto sign in after import).
    """
    preview = preview_accounts(db, content, fmt)
    records = _records(content, fmt)
    passwords = _merge_credentials(records) if credentials is not None else {}
    imported = 0
    saved = 0
    failed = 0
    sign_in_ids: list[int] = []
    for row in preview.rows:
        if row["action"] != "new":
            continue
        password = passwords.get(row["email"])
        if password:
            # Savepoint per row: a failed vault write undoes only this row (no half-created account),
            # never the rows already imported in this batch.
            sp = db.begin_nested()
            try:
                account = _create_from_row(db, row, default_group)
                account_service.save_credential(db, account, password, credentials, log_activity=False)
                sp.commit()
            except Exception:
                sp.rollback()
                failed += 1
                continue
            saved += 1
            sign_in_ids.append(account.id)
        else:
            _create_from_row(db, row, default_group)
        imported += 1
    counts = preview.counts
    activity_service.log(
        db,
        "accounts_imported",
        f"Imported {imported} account(s); skipped {counts['exists']} existing, "
        f"{counts['duplicate']} duplicate, {counts['invalid']} invalid; stored {saved} password(s)",
    )
    return {
        "imported": imported,
        "skipped": counts["total"] - imported,
        "invalid": counts["invalid"],
        "saved": saved,
        "failed": failed,
        "sign_in_ids": sign_in_ids,
    }


__all__ = [
    "MAX_IMPORT_BYTES",
    "ImportPreview",
    "PendingImports",
    "apply_accounts_import",
    "decode_upload",
    "fmt_from_name",
    "preview_accounts",
]


def decode_upload(content: bytes) -> str:
    return _decode(content)


def fmt_from_name(filename: str, content: str) -> str:
    return _fmt_from_name(filename, content)
