"""Metadata export page and download."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from ..repositories import AccountRepository, GroupRepository
from ..services import activity_service, export_service
from ..web import UNLOCKED, UNLOCKED_CSRF, get_db, render

router = APIRouter()


@router.get("/export", response_class=HTMLResponse, dependencies=UNLOCKED)
async def export_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    return render(
        request,
        "export.html",
        {"counts": AccountRepository(db).counts(), "groups": GroupRepository(db).list_with_counts()},
        db=db,
    )


@router.post("/export", dependencies=UNLOCKED_CSRF)
async def export_download(request: Request, db: Session = Depends(get_db)) -> Response:
    raw = await request.form()
    fmt = str(raw.get("fmt") or "csv").lower()
    if fmt not in ("csv", "json"):
        fmt = "csv"
    raw_group = str(raw.get("group_id") or "")
    accounts = AccountRepository(db).all_for_export()
    if raw_group.isdigit():
        gid = int(raw_group)
        accounts = [a for a in accounts if a.group_id == gid]
    activity_service.log(db, "accounts_exported", f"Exported metadata for {len(accounts)} account(s) as {fmt.upper()}")
    db.commit()
    if fmt == "json":
        return Response(
            export_service.accounts_to_json(accounts),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{export_service.export_filename("json")}"'},
        )
    return Response(
        export_service.accounts_to_csv(accounts),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{export_service.export_filename("csv")}"'},
    )
