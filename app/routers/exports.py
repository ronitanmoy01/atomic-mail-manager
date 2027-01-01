"""Export page: preview the selected accounts, then download them with their stored passwords."""

from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from ..repositories import AccountRepository, GroupRepository
from ..services import activity_service, export_service
from ..web import UNLOCKED, UNLOCKED_CSRF, get_db, get_state, redirect_to, render

router = APIRouter()

_MEDIA_TYPES = {"csv": "text/csv; charset=utf-8", "json": "application/json", "txt": "text/plain; charset=utf-8"}


def _selected(db: Session, ids_raw: str, group_raw: str) -> tuple[list, str]:
    """Accounts for an export selection: optional id list, then optional group filter."""
    accounts = AccountRepository(db).all_for_export(export_service.parse_ids(ids_raw) or None)
    group_id = group_raw if group_raw.isdigit() else ""
    if group_id:
        accounts = [a for a in accounts if a.group_id == int(group_id)]
    return accounts, group_id


@router.get("/export", response_class=HTMLResponse, dependencies=UNLOCKED)
async def export_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    state = get_state(request)
    qp = request.query_params
    fmt = export_service.parse_format(qp.get("fmt"))
    accounts, group_id = _selected(db, qp.get("ids") or "", qp.get("group_id") or "")
    rows = []
    for account in accounts:
        password = export_service.password_for(account, state.credentials)
        rows.append(
            {
                "email": account.email,
                "display_name": account.display_name,
                "group": account.group.name if account.group else "",
                "favorite": bool(account.favorite),
                "has_password": bool(password),
                # TXT is whitespace-separated ('email password'), so a password with spaces cannot round-trip.
                "password_has_spaces": any(ch.isspace() for ch in password),
            }
        )
    preview = {
        "rows": rows,
        "total": len(rows),
        "with_password": sum(1 for r in rows if r["has_password"]),
        "without_password": sum(1 for r in rows if not r["has_password"]),
        "txt_space_risk": fmt == "txt" and any(r["password_has_spaces"] for r in rows),
    }
    return render(
        request,
        "export.html",
        {
            "counts": AccountRepository(db).counts(),
            "groups": GroupRepository(db).list_with_counts(),
            "fmt": fmt,
            "group_id": group_id,
            "ids": ",".join(str(i) for i in export_service.parse_ids(qp.get("ids") or "")),
            "preview": preview,
        },
        db=db,
    )


@router.post("/export", dependencies=UNLOCKED_CSRF)
async def export_preview(request: Request) -> Response:
    """Normalise the selection form and show the preview (GET /export) — nothing is downloaded yet."""
    raw = await request.form()
    query: dict[str, str] = {"fmt": export_service.parse_format(str(raw.get("fmt") or "csv"))}
    group_id = str(raw.get("group_id") or "")
    if group_id.isdigit():
        query["group_id"] = group_id
    ids = export_service.parse_ids(str(raw.get("ids") or ""))
    if ids:
        query["ids"] = ",".join(str(i) for i in ids)
    return redirect_to(f"/export?{urlencode(query)}")


@router.post("/export/download", dependencies=UNLOCKED_CSRF)
async def export_download(request: Request, db: Session = Depends(get_db)) -> Response:
    """Download the confirmed export with the stored passwords (read from the vault now, never logged)."""
    state = get_state(request)
    raw = await request.form()
    fmt = export_service.parse_format(str(raw.get("fmt") or "csv"))
    accounts, _ = _selected(db, str(raw.get("ids") or ""), str(raw.get("group_id") or ""))
    passwords = {a.id: export_service.password_for(a, state.credentials) for a in accounts}
    if fmt == "json":
        body = export_service.accounts_to_json(accounts, passwords)
    elif fmt == "txt":
        body = export_service.accounts_to_txt(accounts, passwords)
    else:
        body = export_service.accounts_to_csv(accounts, passwords)
    activity_service.log(
        db,
        "accounts_exported",
        f"Exported {len(accounts)} account(s) including stored passwords as {fmt.upper()}",
    )
    db.commit()
    filename = export_service.export_filename(fmt)
    headers = {
        "Content-Disposition": f'attachment; filename="{filename}"',
        "Cache-Control": "no-store",
    }
    return Response(body, media_type=_MEDIA_TYPES[fmt], headers=headers)
