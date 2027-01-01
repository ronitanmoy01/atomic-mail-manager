"""Sign-in workflow: open accounts in their isolated profile, sign in automatically, track session status."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from ..models import Account, AccountStatus, utcnow
from . import activity_service
from .account_service import set_status
from .browser_service import BrowserService, _first_line, target_closed
from .credential_service import CredentialService
from .errors import BrowserError, ValidationError

BULK_SLOT_WAIT_S = 30.0  # how long a second bulk run waits for the first one to release the browser slots


def _is_blank(ctx) -> bool:
    try:
        url = ctx.page.url or ""
    except Exception:
        return False
    return not url or url == "about:blank"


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
        set_status(account, AccountStatus.AUTH_REQUIRED, "Press Open to sign in automatically")
    else:
        set_status(account, AccountStatus.NOT_LOGGED_IN, "Press Open to sign in automatically")
    return event


async def _save_browser_state(db: Session, account: Account, browser: BrowserService) -> None:
    """Save the account's encrypted session state; a failure is logged (no secrets) and raised to the user."""
    db.commit()  # release SQLite's single writer before awaiting the browser (parallel sign-ins share the DB)
    try:
        await browser.save_state(account.id)
    except BrowserError as exc:
        activity_service.log(db, "browser_state_failed", str(exc), account=account, level="error")
        db.commit()
        raise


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
        for attempt in range(2):
            ctx = await browser.open(account.id, account.profile_id, busy=busy)
            activity_service.log(
                db, "browser_opened", f"Browser context {account.profile_id} active", account=account
            )
            db.commit()  # release SQLite's single writer before awaiting the browser
            try:
                if not ctx.navigate_attempted or _is_blank(ctx):
                    # A context left on about:blank by a failed navigation is loaded again instead of just focused.
                    ctx.navigate_attempted = True
                    await browser.goto_login(ctx)
                else:
                    try:
                        await ctx.page.bring_to_front()
                    except Exception as exc:
                        if target_closed(exc):
                            raise BrowserError(f"Could not open {browser.entry_url()}: {_first_line(exc)}") from exc
            except BrowserError as exc:
                if attempt == 0 and target_closed(exc):
                    ctx = await browser.reopen(account.id, account.profile_id, busy=busy)
                    continue
                raise
            if browser.is_alive(account.id):
                break
            if attempt == 1:
                raise BrowserError(
                    "The browser window was closed before the page opened. Click Open again for a fresh window."
                )
        state = await browser.classify(ctx)
    except BrowserError as exc:
        set_status(account, AccountStatus.ERROR, str(exc))
        activity_service.log(db, "login_failed", str(exc), account=account, level="error")
        db.commit()  # the ERROR status and failure event must survive the raised error
        raise
    event = _apply_page_state(db, account, state)
    if state == "logged_in" and event == "login_completed":
        await _save_browser_state(db, account, browser)  # persist the new session while the mailbox is confirmed
    browser.touch(account.id)
    return {
        "state": state,
        "url": _page_url(ctx),
        "has_credentials": credentials.has_password(account.credential_ref or ""),
        "used_stored_credentials": False,
    }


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
        await _save_browser_state(db, account, browser)  # restore after restart needs the fresh session state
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
            set_status(
                account, AccountStatus.AUTH_REQUIRED, "Automatic sign-in paused — complete any CAPTCHA / MFA step"
            )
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


async def _drop_bulk_context(browser: BrowserService, account_id: int) -> None:
    """Close a context the bulk run opened; if its state cannot be saved, drop it anyway so no slot stays stuck."""
    try:
        await browser.close(account_id)
    except Exception:
        try:
            await browser.release(account_id)
        except Exception:
            browser.set_busy(account_id, False)  # last resort: let the idle sweep / LRU eviction take it


async def auto_login_imported(
    db: Session, browser: BrowserService, credentials: CredentialService, accounts: list[Account]
) -> dict[str, Any]:
    """Sign in accounts in parallel using at most max_active_contexts contexts in total.

    Contexts already open before the run (e.g. logged-in sessions the user keeps) are left open, are never
    evicted for a worker, and count toward max_active_contexts. Each worker closes only the context it opened,
    as soon as that account finishes. When open contexts already fill the limit nothing is started and every
    account is reported as needing attention with "blocked": True. One failure never stops the rest.
    """
    targets = [(a.id, a.profile_id) for a in accounts]
    if not targets:
        return {"signed_in": 0, "attention": 0}
    # Another bulk run using the free slots: wait a bounded time so the two runs together never exceed the limit.
    deadline = time.monotonic() + BULK_SLOT_WAIT_S
    while browser.bulk_active:
        if time.monotonic() >= deadline:
            return {"signed_in": 0, "attention": len(targets), "blocked": True}
        await asyncio.sleep(0.25)
    browser.bulk_active = True  # no await between the check above and this line: atomic per event loop
    try:
        open_before = {c.account_id for c in browser.active() if browser.is_alive(c.account_id)}
        limit = max(1, browser.settings.max_active_contexts)
        free = limit - len(open_before)
        if free <= 0:
            return {"signed_in": 0, "attention": len(targets), "blocked": True}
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
                was_open = browser.is_alive(account_id)  # the user's live context: leave it as it was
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
                    if was_open:
                        browser.set_busy(account_id, False)  # never close a context that was already open
                    else:
                        # Free the slot for the next account; the profile (and its saved session) stays on disk.
                        await _drop_bulk_context(browser, account_id)

        workers = min(len(targets), free)
        await asyncio.gather(*(worker() for _ in range(workers)))
        return {"signed_in": signed_in, "attention": attention}
    finally:
        browser.bulk_active = False


async def check_status(db: Session, account: Account, browser: BrowserService) -> str:
    """Re-classify the current page of a running context and update the account status."""
    ctx = browser.get(account.id)
    if ctx is None:
        raise BrowserError("No active browser context for this account.")
    if not browser.is_alive(account.id):
        raise BrowserError("The browser window for this account was closed. Click Open to get a fresh one.")
    state = await browser.classify(ctx)
    browser.touch(account.id)
    event = _apply_page_state(db, account, state)
    if state == "logged_in" and event == "login_completed":
        await _save_browser_state(db, account, browser)  # sign-in confirmed on the page: persist the session
    return state


async def close_account(account: Account, browser: BrowserService, *, save: bool = True) -> bool:
    return await browser.close(account.id, save=save)


def _page_url(ctx) -> str:
    try:
        return ctx.page.url or ""
    except Exception:
        return ""
