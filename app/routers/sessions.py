"""Browser session routes: open (with automatic sign-in), auto sign-in, check, close, reset, status JSON."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Account, AccountStatus
from ..services import account_service, activity_service, session_service
from ..services.errors import AmmError, BrowserError, NotFoundError
from ..web import UNLOCKED, UNLOCKED_CSRF, flash_redirect, get_db, get_state, render, safe_next, utcfrom

router = APIRouter(prefix="/sessions")


def _back(raw, fallback: str) -> str:
    return safe_next(str(raw.get("next") or ""), fallback)


@router.get("", response_class=HTMLResponse, dependencies=UNLOCKED)
async def sessions_page(request: Request, db: Session = Depends(get_db)) -> HTMLResponse:
    state = get_state(request)
    active = []
    running: list[int] = []
    for ctx in state.browser.active():
        account = db.get(Account, ctx.account_id)
        if account is None:
            continue
        running.append(account.id)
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
                "has_credential": bool(account.credential_ref) and state.credentials.has_password(account.credential_ref),
            }
        )
    all_enabled = list(db.scalars(select(Account).where(Account.enabled.is_(True)).order_by(Account.email)).all())
    candidates = sorted(all_enabled, key=lambda a: (a.id not in running, (a.email or "").lower()))
    return render(
        request,
        "sessions.html",
        {
            "active": active,
            "max_active": state.settings.max_active_contexts,
            "timeout_min": state.settings.session_inactivity_timeout_min,
            "running_ids": running,
            "candidates": candidates,
            "total_enabled": len(all_enabled),
        },
        db=db,
    )


@router.get("/status", dependencies=UNLOCKED)
async def sessions_status(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    state = get_state(request)
    open_ids = [c.account_id for c in state.browser.active()]
    rows = db.execute(select(Account.id, Account.status).where(Account.id.in_(open_ids))).all() if open_ids else []
    return JSONResponse(
        {
            "open_ids": open_ids,
            "statuses": {str(aid): status for aid, status in rows},
        }
    )


@router.post("/close-all", dependencies=UNLOCKED_CSRF)
async def close_all(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    count = len(state.browser.active())
    failure = ""
    try:
        await state.browser.close_all()
    except BrowserError as exc:
        failure = str(exc)
    if count:
        activity_service.log(db, "browser_closed", f"Closed {count} browser context(s)")
        if failure:
            activity_service.log(db, "browser_state_failed", failure, level="error")
        db.commit()
    if failure:
        return flash_redirect(_back(raw, "/sessions"), failure, "error")
    return flash_redirect(
        _back(raw, "/sessions"), f"Closed {count} browser context(s). Session state was saved (encrypted)."
    )


@router.post("/sweep", dependencies=UNLOCKED_CSRF)
async def sweep(request: Request, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    failure = ""
    closed: list[int] = []
    try:
        closed = await state.browser.sweep_inactive()
    except BrowserError as exc:
        failure = str(exc)
    if closed:
        activity_service.log(db, "browser_closed", f"Closed {len(closed)} inactive browser context(s)")
    if failure:
        activity_service.log(db, "browser_state_failed", failure, level="error")
    if closed or failure:
        db.commit()
    if failure:
        return flash_redirect(_back(raw, "/sessions"), failure, "error")
    return flash_redirect(_back(raw, "/sessions"), f"Closed {len(closed)} inactive browser context(s).")


@router.post("/{account_id}/open", dependencies=UNLOCKED_CSRF)
async def session_open(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    """Open the account's browser context and sign in automatically (an already-valid session stays as it is)."""
    state = get_state(request)
    raw = await request.form()
    back = _back(raw, f"/accounts/{account_id}")
    try:
        account = account_service.get_account(db, account_id)
        result = await session_service.open_and_login(db, account, state.browser, state.credentials)
        db.commit()
    except AmmError as exc:
        # Keep what the attempt already recorded (e.g. the browser opened on the sign-in page before auto
        # sign-in found no stored password); the services commit their own ERROR states.
        db.commit()
        return flash_redirect(back, str(exc), "error")
    msg, level = auto_login_flash(result)
    return flash_redirect(back, msg, level)


@router.post("/{account_id}/login", dependencies=UNLOCKED_CSRF)
async def session_login(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    back = _back(raw, f"/accounts/{account_id}")
    try:
        account = account_service.get_account(db, account_id)
        result = await session_service.auto_login(db, account, state.browser, state.credentials)
        db.commit()
    except AmmError as exc:
        db.rollback()
        return flash_redirect(back, str(exc), "error")
    return _auto_login_response(back, result)


@router.post("/{account_id}/open-and-login", dependencies=UNLOCKED_CSRF)
async def session_open_and_login(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    """Open the account's profile if needed, then Auto sign in. A logged-in account is signed out first."""
    state = get_state(request)
    raw = await request.form()
    back = _back(raw, f"/accounts/{account_id}")
    try:
        account = account_service.get_account(db, account_id)
        result = await session_service.open_and_login(db, account, state.browser, state.credentials, relogin=True)
        db.commit()
    except AmmError as exc:
        db.rollback()
        return flash_redirect(back, str(exc), "error")
    msg, level = auto_login_flash(result)
    return flash_redirect(back, msg, level)


def auto_login_flash(result: dict) -> tuple[str, str]:
    """User-facing flash (message, level) for an auto_login / open_and_login result."""
    outcome = result["outcome"]
    if outcome == "logged_in":
        return "Signed in with the stored credential — the mailbox is open.", "success"
    if outcome == "rejected":
        return (
            f"Auto sign in stopped: {result['message']}. Check the email and password (Edit account) or finish in "
            "the browser window, then press Check status.",
            "warning",
        )
    if outcome == "submitted":
        return result["message"] + " Press Check status when the mailbox shows.", "warning"
    return (
        f"Paused: {result['message']} Complete any CAPTCHA / MFA step yourself in the browser window, "
        "then press Check status.",
        "warning",
    )


def _auto_login_response(back: str, result: dict) -> Response:
    msg, level = auto_login_flash(result)
    return flash_redirect(back, msg, level)


@router.post("/{account_id}/check", dependencies=UNLOCKED_CSRF)
async def session_check(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    back = _back(raw, f"/accounts/{account_id}")
    try:
        account = account_service.get_account(db, account_id)
        page_state = await session_service.check_status(db, account, state.browser)
        db.commit()
    except AmmError as exc:
        db.rollback()
        return flash_redirect(back, str(exc), "error")
    if page_state == "logged_in":
        return flash_redirect(back, "Page check: the account is logged in — the mailbox session is active.", "success")
    if account.status == AccountStatus.SESSION_EXPIRED.value:
        return flash_redirect(
            back, "Page check: the saved session has expired. Press Open to sign in again automatically.", "warning"
        )
    return flash_redirect(back, "Page check: the sign-in page is showing. Press Open to sign in automatically.", "info")


@router.post("/{account_id}/close", dependencies=UNLOCKED_CSRF)
async def session_close(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    back = _back(raw, "/sessions")
    try:
        account = account_service.get_account(db, account_id)
    except NotFoundError as exc:
        return flash_redirect(back, str(exc), "error")
    try:
        closed = await session_service.close_account(account, state.browser)
    except BrowserError as exc:
        activity_service.log(db, "browser_state_failed", str(exc), account=account, level="error")
        db.commit()
        return flash_redirect(back, str(exc), "error")
    if closed:
        activity_service.log(db, "browser_closed", "Browser context closed; session state saved", account=account)
        db.commit()
        return flash_redirect(
            back, f"Closed the browser context for {account.email}. Its session state was saved (encrypted).", "success"
        )
    return flash_redirect(back, f"{account.email} has no running browser context.", "info")


@router.post("/{account_id}/reset", dependencies=UNLOCKED_CSRF)
async def session_reset(request: Request, account_id: int, db: Session = Depends(get_db)) -> Response:
    state = get_state(request)
    raw = await request.form()
    back = _back(raw, f"/accounts/{account_id}")
    try:
        account = account_service.get_account(db, account_id)
    except NotFoundError as exc:
        return flash_redirect(back, str(exc), "error")
    if state.browser.get(account.id) is not None:
        return flash_redirect(back, "Close the browser context before resetting its browser state.", "warning")
    try:
        await state.browser.states.delete(account.profile_id)
    except AmmError as exc:
        return flash_redirect(back, str(exc), "error")
    account_service.set_status(account, AccountStatus.SAVED, "Browser state reset")
    account.last_login_at = None
    activity_service.log(
        db,
        "profile_reset",
        f"Deleted saved browser state for {account.profile_id}; sign-in is required again",
        account=account,
    )
    db.commit()
    return flash_redirect(
        back, f"Reset the saved browser state for {account.email}. Press Open to sign in again automatically.", "success"
    )
