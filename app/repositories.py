"""Database queries, kept free of business logic and secrets."""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from .models import Account, AccountStatus, ActivityLog, Counter, Group, utcnow

# UI status buckets -> stored status values (disabled is a separate flag, not a stored status).
STATUS_BUCKETS: dict[str, tuple[str, ...]] = {
    "saved": (AccountStatus.SAVED.value,),
    "not_logged_in": (AccountStatus.NOT_LOGGED_IN.value,),
    "logged_in": (AccountStatus.LOGGED_IN.value,),
    "session_expired": (AccountStatus.SESSION_EXPIRED.value,),
    "auth_required": (AccountStatus.AUTH_REQUIRED.value,),
    "error": (AccountStatus.ERROR.value,),
}

SORT_OPTIONS: dict[str, str] = {
    "recent": "activity",
    "email_asc": "email_asc",
    "email_desc": "email_desc",
    "name_asc": "name_asc",
    "created_desc": "created_desc",
    "created_asc": "created_asc",
    "last_login": "last_login",
}


@dataclass
class AccountFilter:
    q: str = ""
    status: str = ""  # "", disabled, login_required, favorite, or a STATUS_BUCKETS key
    group_id: int | None = None
    sort: str = "recent"
    page: int = 1
    per_page: int = 24


class AccountRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get(self, account_id: int) -> Account | None:
        return self.db.get(Account, account_id)

    def get_by_email(self, email: str) -> Account | None:
        return self.db.scalar(select(Account).where(func.lower(Account.email) == email.strip().lower()))

    def next_profile_seq(self) -> int:
        """Allocate the next profile sequence from a persisted counter, never below existing rows."""
        row = self.db.get(Counter, "profile_seq")
        current = int(self.db.scalar(select(func.max(Account.profile_seq))) or 0)
        current = max(current, row.value if row is not None else 0)
        nxt = current + 1
        if row is None:
            self.db.add(Counter(key="profile_seq", value=nxt))
        else:
            row.value = nxt
        self.db.flush()
        return nxt

    def list(self, f: AccountFilter) -> tuple[list[Account], int]:
        stmt = select(Account).options(selectinload(Account.group))
        count_stmt = select(func.count(Account.id))
        clauses = []
        if f.q:
            like = f"%{f.q.strip()}%"
            clauses.append(
                or_(
                    Account.email.ilike(like),
                    Account.display_name.ilike(like),
                    Account.notes.ilike(like),
                    Account.description.ilike(like),
                )
            )
        if f.status == "disabled":
            clauses.append(Account.enabled.is_(False))
        elif f.status == "favorite":
            clauses.append(Account.favorite.is_(True))
            clauses.append(Account.enabled.is_(True))
        elif f.status == "login_required":
            clauses.append(Account.enabled.is_(True))
            clauses.append(
                Account.status.in_(
                    (
                        AccountStatus.NOT_LOGGED_IN.value,
                        AccountStatus.SESSION_EXPIRED.value,
                        AccountStatus.AUTH_REQUIRED.value,
                        AccountStatus.ERROR.value,
                    )
                )
            )
        elif f.status in STATUS_BUCKETS:
            clauses.append(Account.enabled.is_(True))
            clauses.append(Account.status.in_(STATUS_BUCKETS[f.status]))
        if f.group_id is not None:
            clauses.append(Account.group_id == f.group_id)
        for c in clauses:
            stmt = stmt.where(c)
            count_stmt = count_stmt.where(c)

        sort = SORT_OPTIONS.get(f.sort, "activity")
        if sort == "email_asc":
            stmt = stmt.order_by(func.lower(Account.email).asc())
        elif sort == "email_desc":
            stmt = stmt.order_by(func.lower(Account.email).desc())
        elif sort == "name_asc":
            stmt = stmt.order_by(func.lower(Account.display_name).asc(), func.lower(Account.email).asc())
        elif sort == "created_asc":
            stmt = stmt.order_by(Account.created_at.asc(), Account.id.asc())
        elif sort == "created_desc":
            stmt = stmt.order_by(Account.created_at.desc(), Account.id.desc())
        elif sort == "last_login":
            stmt = stmt.order_by(Account.last_login_at.desc().nulls_last(), Account.id.desc())
        else:  # activity / recent
            stmt = stmt.order_by(Account.last_activity_at.desc().nulls_last(), Account.id.desc())

        total = int(self.db.scalar(count_stmt) or 0)
        per_page = max(1, min(f.per_page, 200))
        page = max(1, f.page)
        stmt = stmt.offset((page - 1) * per_page).limit(per_page)
        return list(self.db.scalars(stmt).all()), total

    def all_for_export(self, ids: list[int] | None = None) -> list[Account]:
        stmt = select(Account).options(selectinload(Account.group)).order_by(Account.id.asc())
        if ids:
            stmt = stmt.where(Account.id.in_(ids))
        return list(self.db.scalars(stmt).all())

    def counts(self) -> dict[str, int]:
        rows = self.db.execute(
            select(Account.enabled, Account.status, func.count(Account.id)).group_by(Account.enabled, Account.status)
        ).all()
        out = {
            "total": 0,
            "logged_in": 0,
            "login_required": 0,
            "expired": 0,
            "disabled": 0,
            "saved": 0,
            "error": 0,
            "favorite": 0,
            "with_credentials": 0,
        }
        for enabled, status, n in rows:
            out["total"] += n
            if not enabled:
                out["disabled"] += n
                continue
            if status == AccountStatus.LOGGED_IN.value:
                out["logged_in"] += n
            elif status == AccountStatus.SESSION_EXPIRED.value:
                out["expired"] += n
                out["login_required"] += n
            elif status in (AccountStatus.NOT_LOGGED_IN.value, AccountStatus.AUTH_REQUIRED.value):
                out["login_required"] += n
                if status == AccountStatus.NOT_LOGGED_IN.value:
                    out["saved"] += n
            elif status == AccountStatus.ERROR.value:
                out["error"] += n
                out["login_required"] += n
            else:
                out["saved"] += n
        out["favorite"] = int(self.db.scalar(select(func.count(Account.id)).where(Account.favorite.is_(True))) or 0)
        out["with_credentials"] = int(
            self.db.scalar(select(func.count(Account.id)).where(Account.credential_ref.is_not(None))) or 0
        )
        return out

    def add(self, account: Account) -> Account:
        self.db.add(account)
        self.db.flush()
        return account

    def delete(self, account: Account) -> None:
        self.db.delete(account)
        self.db.flush()

    def touch(self, account: Account) -> None:
        account.updated_at = utcnow()


class GroupRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def get(self, group_id: int) -> Group | None:
        return self.db.get(Group, group_id)

    def by_name(self, name: str) -> Group | None:
        return self.db.scalar(select(Group).where(func.lower(Group.name) == name.strip().lower()))

    def list_with_counts(self) -> list[tuple[Group, int]]:
        rows = self.db.execute(
            select(Group, func.count(Account.id))
            .outerjoin(Account, Account.group_id == Group.id)
            .group_by(Group.id)
            .order_by(func.lower(Group.name))
        ).all()
        return [(g, int(n)) for g, n in rows]

    def add(self, group: Group) -> Group:
        self.db.add(group)
        self.db.flush()
        return group

    def delete(self, group: Group) -> None:
        self.db.delete(group)
        self.db.flush()


class ActivityRepository:
    def __init__(self, db: Session) -> None:
        self.db = db

    def add(self, entry: ActivityLog) -> ActivityLog:
        self.db.add(entry)
        self.db.flush()
        return entry

    def list(
        self, limit: int = 100, offset: int = 0, account_id: int | None = None, event: str = ""
    ) -> tuple[list[ActivityLog], int]:
        stmt = select(ActivityLog)
        count_stmt = select(func.count(ActivityLog.id))
        if account_id is not None:
            stmt = stmt.where(ActivityLog.account_id == account_id)
            count_stmt = count_stmt.where(ActivityLog.account_id == account_id)
        if event:
            stmt = stmt.where(ActivityLog.event == event)
            count_stmt = count_stmt.where(ActivityLog.event == event)
        total = int(self.db.scalar(count_stmt) or 0)
        stmt = stmt.order_by(ActivityLog.ts.desc(), ActivityLog.id.desc()).offset(offset).limit(limit)
        return list(self.db.scalars(stmt).all()), total
