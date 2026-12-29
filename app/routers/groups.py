"""Account group management."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from ..models import Group
from ..repositories import AccountRepository, GroupRepository
from ..services import account_service, activity_service
from ..services.errors import ValidationError
from ..web import UNLOCKED, UNLOCKED_CSRF, flash_redirect, get_db, render

router = APIRouter(prefix="/groups")
_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")


def _color(raw: str, fallback: str = "#6366f1") -> str:
    raw = (raw or "").strip()
    return raw if _COLOR_RE.match(raw) else fallback


@router.get("", response_class=HTMLResponse, dependencies=UNLOCKED)
async def groups_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    groups = GroupRepository(db).list_with_counts()
    ungrouped = AccountRepository(db).counts()["total"] - sum(n for _, n in groups)
    return render(request, "groups.html", {"groups": groups, "ungrouped_count": max(0, ungrouped)}, db=db)


@router.post("", dependencies=UNLOCKED_CSRF)
async def group_create(request: Request, db: Session = Depends(get_db)) -> Response:
    raw = await request.form()
    try:
        name = account_service.clean_group_name(str(raw.get("name") or ""))
        repo = GroupRepository(db)
        if repo.by_name(name) is not None:
            raise ValidationError(f'A group named "{name}" already exists.')
        repo.add(Group(name=name, color=_color(str(raw.get("color") or ""))))
        activity_service.log(db, "settings_updated", f"Created group {name}")
        db.commit()
    except ValidationError as exc:
        db.rollback()
        return flash_redirect("/groups", str(exc), "error")
    return flash_redirect("/groups", f"Created group {name}.")


@router.post("/{group_id}/rename", dependencies=UNLOCKED_CSRF)
async def group_rename(request: Request, group_id: int, db: Session = Depends(get_db)) -> Response:
    raw = await request.form()
    repo = GroupRepository(db)
    group = repo.get(group_id)
    if group is None:
        return flash_redirect("/groups", "Group not found.", "error")
    try:
        name = account_service.clean_group_name(str(raw.get("name") or ""))
        other = repo.by_name(name)
        if other is not None and other.id != group.id:
            raise ValidationError(f'A group named "{name}" already exists.')
        old = group.name
        group.name = name
        if str(raw.get("color") or "").strip():
            group.color = _color(str(raw.get("color") or ""), group.color)
        activity_service.log(db, "account_updated", f"Renamed group {old} to {name}")
        db.commit()
    except ValidationError as exc:
        db.rollback()
        return flash_redirect("/groups", str(exc), "error")
    return flash_redirect("/groups", f"Renamed group to {name}.")


@router.post("/{group_id}/delete", dependencies=UNLOCKED_CSRF)
async def group_delete(request: Request, group_id: int, db: Session = Depends(get_db)) -> Response:
    repo = GroupRepository(db)
    group = repo.get(group_id)
    if group is None:
        return flash_redirect("/groups", "Group not found.", "error")
    name = group.name
    repo.delete(group)
    db.commit()
    return flash_redirect("/groups", f"Deleted group {name}. Its accounts are now ungrouped.")
