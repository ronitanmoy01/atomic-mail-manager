"""Dashboard, activity log, lock screen and health routes."""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Account, ActivityLog
from ..repositories import AccountRepository, GroupRepository
from ..runtime import AppState
from ..security import verify_pin
from ..services import activity_service
from ..version import __version__
from ..web import UNLOCKED, flash_redirect, get_db, get_state, render, templates, utcfrom

router = APIRouter()


@router.get("/healthz")
async def healthz() -> JSONResponse:
    return JSONResponse({"ok": True})


@router.get("/", response_class=HTMLResponse, dependencies=UNLOCKED)
async def dashboard(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    state: AppState = get_state(request)
    counts = AccountRepository(db).counts()
    groups = GroupRepository(db).list_with_counts()
    recent, _ = activity_service.list_activity(db, limit=10)

    today = datetime.now(UTC).date()
    start = datetime.combine(today - timedelta(days=6), datetime.min.time())  # naive UTC, as stored
    rows = db.execute(select(ActivityLog.ts).where(ActivityLog.ts >= start)).scalars().all()
    buckets = {today - timedelta(days=i): 0 for i in range(7)}
    for ts in rows:
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=UTC)
        day = ts.astimezone(UTC).date()
        if day in buckets:
            buckets[day] += 1
    daily = [{"date": d.isoformat(), "count": n} for d, n in sorted(buckets.items())]

    active = []
    for ctx in state.browser.active():
        account = db.get(Account, ctx.account_id)
        if account is None:
            continue
        try:
            url = ctx.page.url or ""
        except Exception:
            url = ""
        active.append(
            {
                "account": account,
                "opened_at": utcfrom(ctx.opened_at),
                "last_used": utcfrom(ctx.last_used),
                "url": url,
            }
        )

    return render(
        request,
        "dashboard.html",
        {
            "counts": counts,
            "groups": groups,
            "recent": recent,
            "daily": daily,
            "active": active,
            "browser_max": state.settings.max_active_contexts,
            "sessions_active": len(state.browser.active()),
        },
        db=db,
    )


@router.get("/logs", response_class=HTMLResponse, dependencies=UNLOCKED)
async def logs(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    state: AppState = get_state(request)
    event = request.query_params.get("event", "").strip()
    raw_account = request.query_params.get("account_id", "").strip()
    account_id = int(raw_account) if raw_account.isdigit() else None
    try:
        page = max(1, int(request.query_params.get("page", "1") or "1"))
    except ValueError:
        page = 1
    per_page = 50
    items, total = activity_service.list_activity(
        db, limit=per_page, offset=(page - 1) * per_page, account_id=account_id, event=event
    )
    pages = max(1, math.ceil(total / per_page))
    params = {"event": event}
    if account_id is not None:
        params["account_id"] = str(account_id)
    return render(
        request,
        "logs.html",
        {
            "logs": items,
            "total": total,
            "page": page,
            "pages": pages,
            "event": event,
            "account_id": account_id,
            "events": state.events,
            "base_qs": urlencode(params),
        },
        db=db,
    )


def _render_lock(request: Request, error: str = "", status_code: int = 200) -> HTMLResponse:
    state: AppState = get_state(request)
    base = {
        "request": request,
        "app_name": state.settings.app_name,
        "app_version": __version__,
        "theme": request.cookies.get("amm_theme", "") or state.settings.theme,
        "csrf_token": getattr(request.state, "csrf_token", "") or request.cookies.get("amm_csrf", ""),
        "pin_set": bool(state.security.pin_hash),
        "error": error,
        "data_dir": str(state.paths.data_dir),
    }
    return templates.TemplateResponse(request, "lock.html", base, status_code=status_code)


@router.get("/lock", response_class=HTMLResponse)
async def lock_page(request: Request) -> HTMLResponse:
    return _render_lock(request)


@router.post("/lock", response_class=HTMLResponse)
async def unlock(request: Request, db: Session = Depends(get_db)) -> Response:
    state: AppState = get_state(request)
    form = await request.form()
    if not state.security.pin_hash:
        state.lock.unlock()
        return RedirectResponse("/", status_code=303)
    pin = str(form.get("pin") or "").strip()
    if verify_pin(pin, state.security.pin_hash):
        state.lock.unlock()
        activity_service.log(db, "dashboard_unlocked", "Dashboard unlocked with PIN")
        db.commit()
        return RedirectResponse("/", status_code=303)
    return _render_lock(request, "Incorrect PIN. Try again.", status_code=400)


@router.get("/about", response_class=HTMLResponse, dependencies=UNLOCKED)
async def about(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    state: AppState = get_state(request)
    return render(request, "about.html", {"data_dir": str(state.paths.data_dir)}, db=db)


__all__ = ["router", "flash_redirect", "func"]
