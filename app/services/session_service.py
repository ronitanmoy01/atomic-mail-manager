"""Guided login workflow: open accounts in their isolated profile, fill forms, track session status."""

from __future__ import annotations

import asyncio
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from ..models import Account, AccountStatus, utcnow
from . import activity_service
from .account_service import set_status
from .browser_service import BrowserService, _first_line
from .credential_service import CredentialService
from .errors import BrowserError, ValidationError


def _apply_page_state(db: Session, account: Account, page_state: str) -> str:
    """Translate a classified page into the stored account status. Returns the event logged, if any.

    'auth_required' only means the login form is showing when BrowserService.classify() checked a settled page
    (it waits out the site's landing/loading routes), so the session really has ended.
    """
    now = utcnow()
    account.last_activity_at = now
    account.updated_at = now
    event = ""
    if page_state == "logged_in":
        if account.status != AccountStatus.LOGGED_IN.value:
            account.last_login_at = now
            event = "login_completed"
            activity_service.log(
                db, event, "Authenticated page detected in the account's browser profile", account=account
            )
        set_status(account, AccountStatus.LOGGED_IN)
        return event
    if page_state == "unknown":
        # Blank tab: nothing was checked, so the stored status is left as it is.
        return ""
    # Login form is showing (or the site has not confirmed a session).
    if account.status == AccountStatus.LOGGED_IN.value:
        set_status(account, AccountStatus.SESSION_EXPIRED, "Saved session is no longer valid; sign in again")
        event = "session_expired"
        activity_service.log(db, event, "Saved session is no longer valid", account=account, level="warning")
    elif account.status in (
        AccountStatus.SESSION_EXPIRED.value,
        AccountStatus.AUTH_REQUIRED.value,
        AccountStatus.ERROR.value,
    ):
        set_status(account, AccountStatus.AUTH_REQUIRED, "Sign in manually in the browser window")
    else:
        set_status(account, AccountStatus.NOT_LOGGED_IN, "Sign in manually in the browser window")
    return event


async def open_account(
    db: Session, account: Account, browser: BrowserService, credentials: CredentialService, *, busy: bool = False
) -> dict[str, Any]:
    """Open (or reuse) the account's persistent browser profile and report the resulting state."""
    activity_service.log(db, "login_initiated", f"Open requested for {account.email}", account=account)
    db.commit()  # release SQLite's single writer before awaiting the browser (parallel sign-ins share the DB)
    if not account.enabled:
        db.commit()  # keep the attempt in the activity log even though the call fails
        raise BrowserError("This account is disabled. Enable it before opening a mailbox session.")
    try:
        ctx = await browser.open(account.id, account.profile_id, busy=busy)
        activity_service.log(
            db, "browser_opened", f"Browser profile {account.profile_id} active", account=account
        )
        db.commit()  # release SQLite's single writer before awaiting the browser
        if not ctx.navigate_attempted:
            ctx.navigate_attempted = True
            await browser.goto_login(ctx)
        else:
            try:
                await ctx.page.bring_to_front()
            except Exception:
                pass
        state = await browser.classify(ctx)
    except BrowserError as exc:
        set_status(account, AccountStatus.ERROR, str(exc))
        activity_service.log(db, "login_failed", str(exc), account=account, level="error")
        db.commit()  # the ERROR status and failure event must survive the raised error
        raise
    _apply_page_state(db, account, state)
    browser.touch(account.id)
    return {
        "state": state,
        "url": _page_url(ctx),
        "has_credentials": credentials.has_password(account.credential_ref or ""),
        "used_stored_credentials": False,
    }


async def fill_login_form(db: Session, account: Account, browser: BrowserService, credentials: CredentialService) -> dict[str, bool]:
    """Fill the visible login form from the stored credential. Never submits; CAPTCHA/MFA stay manual."""
    ctx = browser.get(account.id)
    if ctx is None:
        raise BrowserError("Open the account first so its browser profile is running.")
    if not account.credential_ref:
        raise ValidationError("No stored credential for this account. Save a password on the account page first.")
    password = credentials.get_password(account.credential_ref)
    if password is None:
        raise ValidationError("The stored credential could not be read from the credential store. Save it again.")
    filled = await browser.fill_credentials(ctx, account.email, password)
    browser.touch(account.id)
    account.last_activity_at = utcnow()
    if not filled["password"]:
        raise BrowserError("No login password field is visible yet. Open the login page, then try again.")
    if account.status != AccountStatus.LOGGED_IN.value:
        set_status(account, AccountStatus.AUTH_REQUIRED, "Form filled — review and submit it in the browser window")
    return filled


async def auto_login(db: Session, account: Account, browser: BrowserService, credentials: CredentialService) -> dict[str, Any]:
    """Sign in with the stored credential through the official form. CAPTCHA/MFA are left for the user."""
    if not account.enabled:
        raise ValidationError("This account is disabled. Enable it before signing in.")
    ctx = browser.get(account.id)
    if ctx is None:
        raise BrowserError("Open the account first so its browser profile is running.")
    if not account.credential_ref:
        raise ValidationError("No stored credential for this account. Save a password on the account page first.")
    password = credentials.get_password(account.credential_ref)
    if password is None:
        raise ValidationError("The stored credential could not be read from the credential store. Save it again.")
    activity_service.log(db, "login_auto_started", "Automatic sign-in started with the stored credential", account=account)
    db.commit()  # release SQLite's single writer before the slow browser sign-in (parallel workers share the DB)
    try:
        result = await browser.auto_login(ctx, account.email, password)
    except BrowserError as exc:
        set_status(account, AccountStatus.ERROR, str(exc))
        activity_service.log(db, "login_failed", str(exc), account=account, level="error")
        db.commit()  # the ERROR status and failure event must survive the raised error
        raise
    except Exception as exc:  # a browser hiccup is not a rejected sign-in: report it, keep the status honest
        set_status(account, AccountStatus.ERROR, _first_line(exc))
        activity_service.log(db, "login_failed", _first_line(exc), account=account, level="error")
        db.commit()
        raise BrowserError(f"Auto sign in failed: {_first_line(exc)}") from exc
    browser.touch(account.id)
    outcome = result["outcome"]
    if outcome == "logged_in":
        _apply_page_state(db, account, "logged_in")
    elif outcome == "rejected":
        if account.status != AccountStatus.LOGGED_IN.value:
            set_status(account, AccountStatus.AUTH_REQUIRED, result["message"])
        activity_service.log(db, "login_failed", result["message"], account=account, level="warning")
    elif outcome == "submitted":
        if account.status != AccountStatus.LOGGED_IN.value:
            set_status(account, AccountStatus.AUTH_REQUIRED, result["message"])
        activity_service.log(db, "login_auto_unconfirmed", result["message"], account=account, level="warning")
    else:
        if account.status != AccountStatus.LOGGED_IN.value:
            set_status(account, AccountStatus.AUTH_REQUIRED, "Sign in manually in the browser window")
        activity_service.log(db, "login_auto_paused", result["message"], account=account, level="warning")
    return result


async def open_and_login(
    db: Session,
    account: Account,
    browser: BrowserService,
    credentials: CredentialService,
    *,
    relogin: bool = False,
    busy: bool = False,
) -> dict[str, Any]:
    """Open the account's profile if needed, then Auto sign in. relogin signs a logged-in account in again."""
    if browser.get(account.id) is None:
        await open_account(db, account, browser, credentials, busy=busy)
    elif busy:
        browser.set_busy(account.id, True)
    if relogin and account.status == AccountStatus.LOGGED_IN.value:
        # Drop the site's session cookies so the official sign-in form is shown again.
        await browser.clear_cookies(account.id)
        set_status(account, AccountStatus.NOT_LOGGED_IN, "Re-signing in with the stored credential")
        activity_service.log(db, "login_initiated", "Re-sign in requested with the stored credential", account=account)
    return await auto_login(db, account, browser, credentials)


async def auto_login_imported(
    db: Session, browser: BrowserService, credentials: CredentialService, accounts: list[Account]
) -> dict[str, int]:
    """Sign in imported accounts in parallel, up to max_active_contexts at once. One failure never stops the rest.

    Each worker gets its own Session (SQLAlchemy sessions are not safe to share across coroutines) and its
    own browser context; the context is closed as soon as that account finishes so the next account starts
    at once instead of waiting on (or evicting) a finished profile.
    """
    targets = [(a.id, a.profile_id) for a in accounts]
    if not targets:
        return {"signed_in": 0, "attention": 0}
    sessions = sessionmaker(bind=db.get_bind(), autoflush=False, expire_on_commit=False)
    signed_in = 0
    attention = 0
    queue: asyncio.Queue[tuple[int, str]] = asyncio.Queue()
    for item in targets:
        queue.put_nowait(item)

    async def worker() -> None:
        nonlocal signed_in, attention
        while True:
            try:
                account_id, _profile_id = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            try:
                with sessions() as task_db:
                    account = task_db.get(Account, account_id)
                    if account is None:
                        continue
                    try:
                        result = await open_and_login(task_db, account, browser, credentials, busy=True)
                        task_db.commit()
                    except Exception as exc:  # browser launch failure, unreadable credential…: count it, keep going
                        task_db.rollback()
                        activity_service.log(
                            task_db,
                            "login_failed",
                            f"Auto sign in after import failed: {_first_line(exc)}",
                            account=account,
                            level="warning",
                        )
                        task_db.commit()
                        attention += 1
                        continue
                    if result["outcome"] == "logged_in":
                        signed_in += 1
                    else:
                        attention += 1
            finally:
                # Free the slot for the next account; the profile (and its saved session) stays on disk.
                try:
                    await browser.close(account_id)
                except Exception:
                    pass

    workers = min(max(1, browser.settings.max_active_contexts), len(targets))
    await asyncio.gather(*(worker() for _ in range(workers)))
    return {"signed_in": signed_in, "attention": attention}


async def check_status(db: Session, account: Account, browser: BrowserService) -> str:
    """Re-classify the current page of a running context and update the account status."""
    ctx = browser.get(account.id)
    if ctx is None:
        raise BrowserError("No active browser context for this account.")
    state = await browser.classify(ctx)
    browser.touch(account.id)
    _apply_page_state(db, account, state)
    return state


async def close_account(account: Account, browser: BrowserService) -> bool:
    return await browser.close(account.id)


def _page_url(ctx) -> str:
    try:
        return ctx.page.url or ""
    except Exception:
        return ""
