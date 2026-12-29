"""Guided login workflow (session_service) plus the same flow over HTTP (sessions router)."""

from __future__ import annotations

import re
import time
from urllib.parse import parse_qsl, urlparse

import pytest
from conftest import (
    ATOMIC_PASSWORD,
    ATOMIC_USERNAME,
    MAILBOX_ENTRY_URL,
    TEST_PASSWORD,
    FakePlaywright,
    add_account,
    csrf_get,
    csrf_post,
    get_account_row,
    make_settings,
    save_password,
)
from sqlalchemy import select

from app.config import CREDENTIAL_SERVICE
from app.models import Account, AccountStatus, ActivityLog
from app.services import account_service, session_service
from app.services.errors import BrowserError, ValidationError

LOGIN_URL = "https://atomicmail.io/"
INBOX_URL = "https://atomicmail.io/inbox"
# The live site lands on /app/mailbox/<id> after sign-in, which is what inbox_loaded() recognises.
MAILBOX_URL = "https://atomicmail.io/app/mailbox/6b2d70e5230843441fccfe13"
LOGIN_PAGE_URL = "https://atomicmail.io/login"
EMAIL_SELECTOR = "input[type='email']:visible"
PASSWORD_SELECTOR = "input[type='password']:visible"


@pytest.fixture
def pw():
    return FakePlaywright()


@pytest.fixture
def state(make_state, pw, memory_keyring):
    return make_state(browser_factory=pw, keyring_backend=memory_keyring)


def events_for(state, account_id: int) -> list[str]:
    with state.sessions() as db:
        rows = db.scalars(
            select(ActivityLog).where(ActivityLog.account_id == account_id).order_by(ActivityLog.id)
        ).all()
        return [r.event for r in rows]


def account_status(state, account_id: int) -> str:
    row = get_account_row(state, account_id)
    assert row is not None
    return row.status


async def open_fresh(state, account_id: int):
    with state.sessions() as db:
        account = account_service.get_account(db, account_id)
        result = await session_service.open_account(db, account, state.browser, state.credentials)
        db.commit()
        return result


async def fill_fresh(state, account_id: int):
    with state.sessions() as db:
        account = account_service.get_account(db, account_id)
        result = await session_service.fill_login_form(db, account, state.browser, state.credentials)
        db.commit()
        return result


async def check_fresh(state, account_id: int):
    with state.sessions() as db:
        account = account_service.get_account(db, account_id)
        result = await session_service.check_status(db, account, state.browser)
        db.commit()
        return result


async def login_fresh(state, account_id: int):
    with state.sessions() as db:
        account = account_service.get_account(db, account_id)
        try:
            result = await session_service.auto_login(db, account, state.browser, state.credentials)
            db.commit()
            return result
        except Exception:
            # Mirrors the route: the ERROR status/last event committed inside the service survive, the rest is rolled back.
            raise


def atomic_page_hook(**flags):
    def hook(page):
        page.atomic = True
        for k, v in flags.items():
            setattr(page, k, v)

    return hook


def flash_params(resp) -> tuple[str, str]:
    query = urlparse(resp.headers["location"]).query
    params = dict(parse_qsl(query))
    return params.get("msg", ""), params.get("level", "")


def assert_no_password_leak(state, password: str = TEST_PASSWORD) -> None:
    with state.sessions() as db:
        for row in db.scalars(select(ActivityLog)).all():
            assert password not in (row.message or "")
        for row in db.scalars(select(Account)).all():
            assert password not in (row.status_detail or "")
            assert password not in (row.notes or "")


# --------------------------------------------------------------------------- open_account


class TestOpenAccount:
    async def test_open_disabled_account_raises_and_does_not_launch(self, state, pw):
        acc = add_account(state, "off@atomicmail.io", enabled=False)
        with pytest.raises(BrowserError, match="disabled"):
            await open_fresh(state, acc.id)
        assert pw.launched == []
        assert state.browser.active() == []
        assert account_status(state, acc.id) == "saved"
        assert "login_initiated" in events_for(state, acc.id)
        assert "browser_opened" not in events_for(state, acc.id)
        assert "login_failed" not in events_for(state, acc.id)

    async def test_fresh_open_on_login_form_sets_not_logged_in(self, state, pw):
        acc = add_account(state, "fresh@atomicmail.io")
        result = await open_fresh(state, acc.id)
        assert result["state"] == "auth_required"
        assert result["url"] == "https://atomicmail.io/app/auth/sign-in"
        assert result["has_credentials"] is False
        assert result["used_stored_credentials"] is False
        assert account_status(state, acc.id) == AccountStatus.NOT_LOGGED_IN.value
        events = events_for(state, acc.id)
        assert events == ["account_added", "login_initiated", "browser_opened"]
        assert state.browser.get(acc.id) is not None

    async def test_open_logged_in_page_sets_logged_in_last_login_and_logs_once(self, state, pw):
        pw.use_logged_in_inbox()
        acc = add_account(state, "inbox@atomicmail.io")
        result = await open_fresh(state, acc.id)
        assert result["state"] == "logged_in"
        assert result["url"] == MAILBOX_URL
        row = get_account_row(state, acc.id)
        assert row.status == "logged_in"
        assert row.last_login_at is not None
        assert row.last_activity_at is not None
        assert events_for(state, acc.id).count("login_completed") == 1
        assert "login_failed" not in events_for(state, acc.id)

        # Opening again (same context reused) must not duplicate login_completed or reset last_login_at.
        first_login_ts = row.last_login_at
        result2 = await open_fresh(state, acc.id)
        assert result2["state"] == "logged_in"
        row2 = get_account_row(state, acc.id)
        assert row2.last_login_at == first_login_ts
        assert events_for(state, acc.id).count("login_completed") == 1
        assert len(pw.launched) == 1
        assert pw.last_context.page.bring_to_front_calls == 1

    async def test_open_logged_in_then_login_page_marks_session_expired(self, state, pw):
        pw.use_logged_in_inbox()
        acc = add_account(state, "expire@atomicmail.io")
        await open_fresh(state, acc.id)
        assert account_status(state, acc.id) == "logged_in"

        page = pw.last_context.page
        page.has_password = True
        page.url = LOGIN_PAGE_URL  # the site bounced us back to the login form
        result = await check_fresh(state, acc.id)
        assert result == "auth_required"
        row = get_account_row(state, acc.id)
        assert row.status == "session_expired"
        assert row.status_detail
        events = events_for(state, acc.id)
        assert events.count("session_expired") == 1
        assert events.count("login_completed") == 1

        # A second check on the same login page does not log session_expired again (moves to auth_required).
        await check_fresh(state, acc.id)
        assert account_status(state, acc.id) == "auth_required"
        assert events_for(state, acc.id).count("session_expired") == 1

    async def test_open_with_valid_session_waits_out_the_loading_route_and_lands_on_mailbox(self, state, pw):
        # Live behaviour: /app/mailbox/ shows /app/mailbox/loading for a moment, then /app/mailbox/<id>.
        pw.use_logged_in_inbox()
        pw.default_page_hook = lambda page: setattr(page, "settle_polls", 3)
        acc = add_account(state, "routed@atomicmail.io")
        result = await open_fresh(state, acc.id)
        assert result["state"] == "logged_in"
        assert result["url"] == MAILBOX_URL
        assert pw.last_context.page.goto_calls[0] == MAILBOX_ENTRY_URL
        assert account_status(state, acc.id) == "logged_in"
        assert "session_expired" not in events_for(state, acc.id)
        # Checking again from the mailbox keeps the account logged in and never reports an expired session.
        assert await check_fresh(state, acc.id) == "logged_in"
        assert "session_expired" not in events_for(state, acc.id)

    async def test_open_without_session_is_routed_to_sign_in_and_is_not_expired(self, state, pw):
        pw.default_page_hook = lambda page: setattr(page, "settle_polls", 3)
        acc = add_account(state, "routed-out@atomicmail.io")
        result = await open_fresh(state, acc.id)
        assert result["state"] == "auth_required"
        assert result["url"] == "https://atomicmail.io/app/auth/sign-in"
        assert account_status(state, acc.id) == AccountStatus.NOT_LOGGED_IN.value
        assert "session_expired" not in events_for(state, acc.id)

    async def test_logged_in_account_opened_directly_on_loading_route_is_not_marked_expired(self, state, pw):
        pw.use_logged_in_inbox()
        pw.default_page_hook = lambda page: setattr(page, "settle_polls", 2)
        acc = add_account(state, "loading@atomicmail.io")
        await open_fresh(state, acc.id)
        assert account_status(state, acc.id) == "logged_in"

        pw.logged_in_url = MAILBOX_URL + "?again=1"
        assert await state.browser.close(acc.id) is True  # next open launches a fresh profile page
        result = await open_fresh(state, acc.id)
        assert result["state"] == "logged_in"
        assert result["url"] == MAILBOX_URL + "?again=1"
        assert "session_expired" not in events_for(state, acc.id)

    async def test_open_blank_tab_never_marks_a_logged_in_account_expired(self, state, pw):
        pw.use_logged_in_inbox()
        acc = add_account(state, "blanktab@atomicmail.io")
        await open_fresh(state, acc.id)
        assert account_status(state, acc.id) == "logged_in"
        page = pw.last_context.page
        page.url = "about:blank"
        page.has_password = False
        assert await check_fresh(state, acc.id) == "unknown"
        assert account_status(state, acc.id) == "logged_in"
        assert "session_expired" not in events_for(state, acc.id)

    async def test_open_browser_failure_sets_error_status_and_reraises(self, state, pw):
        pw.launch_error = RuntimeError("Chromium exploded")
        acc = add_account(state, "boom@atomicmail.io")
        with pytest.raises(BrowserError, match="Chromium exploded"):
            await open_fresh(state, acc.id)
        row = get_account_row(state, acc.id)
        assert row.status == AccountStatus.ERROR.value
        assert "Chromium exploded" in row.status_detail
        events = events_for(state, acc.id)
        assert "login_failed" in events
        assert "browser_opened" not in events
        assert state.browser.get(acc.id) is None

    async def test_open_goto_failure_sets_error_and_keeps_context_for_retry(self, state, pw):
        acc = add_account(state, "badurl@atomicmail.io")
        pw.default_page_hook = lambda page: setattr(page, "goto_error", RuntimeError("net::ERR_INTERNET_DISCONNECTED"))
        with pytest.raises(BrowserError, match="ERR_INTERNET_DISCONNECTED"):
            await open_fresh(state, acc.id)
        assert account_status(state, acc.id) == "error"
        assert "login_failed" in events_for(state, acc.id)
        assert state.browser.get(acc.id) is not None  # context stays open so the user can retry

    async def test_account_with_stored_credential_reports_has_credentials(self, state, pw):
        acc = add_account(state, "cred@atomicmail.io")
        save_password(state, acc)
        result = await open_fresh(state, acc.id)
        assert result["has_credentials"] is True
        assert result["used_stored_credentials"] is False


# --------------------------------------------------------------------------- fill_login_form


class TestFillLoginForm:
    async def test_fill_without_stored_credential_raises_validation_error(self, state):
        acc = add_account(state, "nocred@atomicmail.io")
        await open_fresh(state, acc.id)
        with pytest.raises(ValidationError, match="No stored credential"):
            await fill_fresh(state, acc.id)
        assert pw_filled(state) == []

    async def test_fill_without_open_context_raises_browser_error(self, state):
        acc = add_account(state, "closed@atomicmail.io")
        save_password(state, acc)
        with pytest.raises(BrowserError, match="Open the account first"):
            await fill_fresh(state, acc.id)

    async def test_fill_with_stored_credential_fills_form_and_never_logs_password(self, state, pw):
        acc = add_account(state, "fill@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        result = await fill_fresh(state, acc.id)
        assert result == {"email": True, "password": True}
        page = pw.last_context.page
        assert (EMAIL_SELECTOR, "fill@atomicmail.io") in page.filled
        assert (PASSWORD_SELECTOR, TEST_PASSWORD) in page.filled
        row = get_account_row(state, acc.id)
        assert row.status == "auth_required"
        assert "review and submit" in row.status_detail.lower()

        with state.sessions() as db:
            for row in db.scalars(select(ActivityLog)).all():
                assert TEST_PASSWORD not in (row.message or "")
            commands = db.scalars(select(ActivityLog)).all()
            assert len(commands) >= 1

    async def test_fill_twice_is_allowed_and_still_no_password_in_logs(self, state, pw):
        acc = add_account(state, "fill2@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        await fill_fresh(state, acc.id)
        await fill_fresh(state, acc.id)
        with state.sessions() as db:
            rows = db.scalars(select(ActivityLog)).all()
            assert all(TEST_PASSWORD not in r.message for r in rows)

    async def test_fill_when_login_form_not_visible_raises_browser_error(self, state, pw):
        acc = add_account(state, "hidden@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        pw.last_context.page.has_password = False
        with pytest.raises(BrowserError, match="password field"):
            await fill_fresh(state, acc.id)

    async def test_fill_does_not_change_logged_in_status(self, state, pw):
        pw.use_logged_in_inbox()
        acc = add_account(state, "in@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        assert account_status(state, acc.id) == "logged_in"
        # No password field on the inbox page -> no fill happens, status must stay logged_in.
        with pytest.raises(BrowserError):
            await fill_fresh(state, acc.id)
        assert account_status(state, acc.id) == "logged_in"

    async def test_fill_with_unreadable_stored_credential(self, state, memory_keyring):
        acc = add_account(state, "gone@atomicmail.io")
        ref = save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        memory_keyring.store.pop((CREDENTIAL_SERVICE, ref))
        with pytest.raises(ValidationError, match="could not be read"):
            await fill_fresh(state, acc.id)


# --------------------------------------------------------------------------- auto_login


class _FakeAtomicBrowser:
    """Stands in for BrowserService in session_service.auto_login; returns a canned outcome or raises."""

    def __init__(self, result=None, error=None):
        self.result = result or {"outcome": "logged_in", "url": "about:blank", "message": "ok"}
        self.error = error
        self.calls: list[tuple[str, str]] = []
        self.touched: list[int] = []

    def get(self, account_id):
        return object()

    async def auto_login(self, ctx, email, password):
        self.calls.append((email, password))
        if self.error is not None:
            raise self.error
        return dict(self.result)

    def touch(self, account_id):
        self.touched.append(account_id)


class TestAutoLogin:
    async def test_no_credential_raises_validation_error_and_runs_nothing(self, state):
        acc = add_account(state, "autonocred@atomicmail.io")
        await open_fresh(state, acc.id)
        with pytest.raises(ValidationError, match="No stored credential"):
            await login_fresh(state, acc.id)
        assert "login_auto_started" not in events_for(state, acc.id)
        assert "login_completed" not in events_for(state, acc.id)

    async def test_without_open_context_raises_browser_error(self, state):
        acc = add_account(state, "autoclosed@atomicmail.io")
        save_password(state, acc)
        with pytest.raises(BrowserError, match="Open the account first"):
            await login_fresh(state, acc.id)
        assert "login_auto_started" not in events_for(state, acc.id)

    async def test_disabled_account_raises_validation_error(self, state):
        acc = add_account(state, "autooff@atomicmail.io", enabled=False)
        save_password(state, acc)
        with pytest.raises(ValidationError, match="disabled"):
            await login_fresh(state, acc.id)
        assert "login_auto_started" not in events_for(state, acc.id)

    async def test_unreadable_credential_raises_validation_error(self, state, memory_keyring):
        acc = add_account(state, "autogone@atomicmail.io")
        ref = save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        memory_keyring.store.pop((CREDENTIAL_SERVICE, ref))
        with pytest.raises(ValidationError, match="could not be read"):
            await login_fresh(state, acc.id)
        assert "login_auto_started" not in events_for(state, acc.id)

    async def test_happy_path_sets_logged_in_and_never_logs_password(self, state, pw):
        pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
        acc = add_account(state, "auto@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        result = await login_fresh(state, acc.id)
        assert result["outcome"] == "logged_in"
        assert result["url"] == MAILBOX_URL
        assert account_status(state, acc.id) == "logged_in"
        assert get_account_row(state, acc.id).last_login_at is not None
        filled = pw.last_context.page.filled
        assert (ATOMIC_USERNAME, "auto@atomicmail.io") in filled
        assert (ATOMIC_PASSWORD, TEST_PASSWORD) in filled
        # Open and auto_login each load the mailbox entry; the site routes it to the sign-in page for typing.
        assert pw.last_context.page.goto_calls[-1] == MAILBOX_ENTRY_URL
        events = events_for(state, acc.id)
        assert events.count("login_auto_started") == 1
        assert events.count("login_completed") == 1
        assert_no_password_leak(state)

    async def test_rejected_marks_auth_required_and_logs_login_failed(self, state, pw):
        pw.default_page_hook = atomic_page_hook(show_login_error=True, inbox_url="")
        acc = add_account(state, "autorejected@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        result = await login_fresh(state, acc.id)
        assert result["outcome"] == "rejected"
        row = get_account_row(state, acc.id)
        assert row.status == AccountStatus.AUTH_REQUIRED.value
        assert "Incorrect password or username" in row.status_detail
        events = events_for(state, acc.id)
        assert events[-1] == "login_failed"
        assert "login_completed" not in events
        with state.sessions() as db:
            last = db.scalars(select(ActivityLog).order_by(ActivityLog.id.desc())).first()
            assert last.level == "warning"
        assert_no_password_leak(state)

    async def test_already_signed_in_returns_logged_in_without_typing(self, state, pw):
        # A valid saved session redirects /app/auth/sign-in -> the inbox, so auto_login sees the mailbox.
        pw.use_logged_in_inbox()
        pw.page_url = pw.logged_in_url = MAILBOX_URL  # where the live site redirects a valid session
        acc = add_account(state, "autoin@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        assert account_status(state, acc.id) == "logged_in"
        result = await login_fresh(state, acc.id)
        assert result["outcome"] == "logged_in"
        assert "Already signed in" in result["message"]
        assert pw.last_context.page.filled == []
        assert_no_password_leak(state)

    async def test_browser_error_marks_error_status_and_reraises(self, state):
        acc = add_account(state, "autoerr@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        fake = _FakeAtomicBrowser(error=BrowserError("Could not open the sign-in page"))
        with state.sessions() as db:
            account = account_service.get_account(db, acc.id)
            with pytest.raises(BrowserError):
                await session_service.auto_login(db, account, fake, state.credentials)
        assert account_status(state, acc.id) == "error"
        assert "login_failed" in events_for(state, acc.id)
        assert fake.calls == [("autoerr@atomicmail.io", TEST_PASSWORD)]

    async def test_unexpected_browser_error_is_reported_as_error_not_a_rejected_sign_in(self, state, pw):
        acc = add_account(state, "autohiccup@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        with state.sessions() as db:
            acct = account_service.get_account(db, acc.id)
            acct.status = AccountStatus.LOGGED_IN.value
            db.commit()
        fake = _FakeAtomicBrowser(error=RuntimeError("Target page, context or browser has been closed"))
        with state.sessions() as db:
            account = account_service.get_account(db, acc.id)
            with pytest.raises(BrowserError, match="Auto sign in failed: Target page, context or browser has been closed"):
                await session_service.auto_login(db, account, fake, state.credentials)
        row = get_account_row(state, acc.id)
        assert row.status == "error" and "closed" in row.status_detail
        assert events_for(state, acc.id)[-1] == "login_failed"

    @pytest.mark.parametrize(
        ("outcome", "expected_event", "expected_status"),
        [
            ("submitted", "login_auto_unconfirmed", AccountStatus.AUTH_REQUIRED.value),
            ("manual", "login_auto_paused", AccountStatus.AUTH_REQUIRED.value),
        ],
    )
    async def test_non_final_outcomes_log_their_event(self, state, outcome, expected_event, expected_status):
        acc = add_account(state, f"auto-{outcome}@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        fake = _FakeAtomicBrowser(result={"outcome": outcome, "url": "", "message": "paused for manual step"})
        with state.sessions() as db:
            account = account_service.get_account(db, acc.id)
            await session_service.auto_login(db, account, fake, state.credentials)
            db.commit()
        assert account_status(state, acc.id) == expected_status
        assert events_for(state, acc.id)[-1] == expected_event
        assert fake.touched == [acc.id]

    async def test_pending_status_after_a_previous_login_is_left_logged_in(self, state):
        acc = add_account(state, "autoprev@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        with state.sessions() as db:
            acct = account_service.get_account(db, acc.id)
            acct.status = AccountStatus.LOGGED_IN.value
            db.commit()
        fake = _FakeAtomicBrowser(result={"outcome": "manual", "url": "", "message": "paused"})
        with state.sessions() as db:
            account = account_service.get_account(db, acc.id)
            await session_service.auto_login(db, account, fake, state.credentials)
            db.commit()
        assert account_status(state, acc.id) == "logged_in"
        assert events_for(state, acc.id)[-1] == "login_auto_paused"


# --------------------------------------------------------------------------- check_status / close_account


class TestAutoLoginImported:
    async def test_signs_in_each_imported_account_and_counts_the_rest(self, state, pw):
        state.browser.submit_pause_ms = 1
        pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
        ok1 = add_account(state, "bulk1@atomicmail.io")
        ok2 = add_account(state, "bulk2@atomicmail.io")
        off = add_account(state, "bulkoff@atomicmail.io", enabled=False)
        none = add_account(state, "bulknone@atomicmail.io")  # no stored credential
        for acc in (ok1, ok2, off):
            save_password(state, acc, TEST_PASSWORD)
        with state.sessions() as db:
            accounts = [account_service.get_account(db, a.id) for a in (ok1, off, none, ok2)]
            outcome = await session_service.auto_login_imported(db, state.browser, state.credentials, accounts)
        assert outcome == {"signed_in": 2, "attention": 2}
        assert account_status(state, ok1.id) == "logged_in" and account_status(state, ok2.id) == "logged_in"
        assert account_status(state, off.id) == "saved"  # disabled: untouched, never launched
        assert account_status(state, none.id) == "saved"  # no credential: counted as attention, loop continued
        assert state.browser.get(off.id) is None  # disabled account never got a browser context
        assert "login_completed" not in events_for(state, off.id)
        assert_no_password_leak(state)

    async def test_a_rejected_account_does_not_stop_the_others(self, state, pw):
        state.browser.submit_pause_ms = 1
        pw.default_page_hook = atomic_page_hook(show_login_error=True, inbox_url="")
        bad = add_account(state, "rej1@atomicmail.io")
        save_password(state, bad, TEST_PASSWORD)
        with state.sessions() as db:
            accounts = [account_service.get_account(db, a.id) for a in (bad,)]
            outcome = await session_service.auto_login_imported(db, state.browser, state.credentials, accounts)
        assert outcome == {"signed_in": 0, "attention": 1}
        assert account_status(state, bad.id) == "auth_required"
        assert_no_password_leak(state)

    async def test_signs_in_three_at_once_and_closes_each_finished_context(self, state, pw, monkeypatch):
        import asyncio

        # Three profiles sign in concurrently; each finished context is closed before the next account starts.
        active = 0
        peak = 0
        peak_contexts = 0

        async def slow_login(db, account, browser, credentials):
            nonlocal active, peak, peak_contexts
            active += 1
            peak = max(peak, active)
            peak_contexts = max(peak_contexts, len(browser.active()))
            await asyncio.sleep(0.02)
            active -= 1
            return {"outcome": "logged_in", "url": "", "message": "ok"}

        monkeypatch.setattr(session_service, "auto_login", slow_login)
        ids = [add_account(state, f"par{i}@atomicmail.io").id for i in range(5)]
        for acc_id in ids:
            save_password(state, get_account_row(state, acc_id), TEST_PASSWORD)
        with state.sessions() as db:
            accounts = [account_service.get_account(db, a) for a in ids]
            outcome = await session_service.auto_login_imported(db, state.browser, state.credentials, accounts)
        assert outcome == {"signed_in": 5, "attention": 0}
        assert peak == 3  # max_active_contexts
        assert peak_contexts <= 3
        assert state.browser.active() == []
        assert all(ctx.closed for ctx in pw.contexts)


class TestCheckAndClose:
    async def test_check_without_context_raises(self, state):
        acc = add_account(state, "nocontext@atomicmail.io")
        with pytest.raises(BrowserError, match="No active browser context"):
            await check_fresh(state, acc.id)
        assert account_status(state, acc.id) == "saved"

    async def test_check_logged_in_after_manual_sign_in(self, state, pw):
        acc = add_account(state, "manual@atomicmail.io")
        await open_fresh(state, acc.id)
        assert account_status(state, acc.id) == "not_logged_in"
        page = pw.last_context.page
        page.url = INBOX_URL
        page.has_password = False
        assert await check_fresh(state, acc.id) == "logged_in"
        assert account_status(state, acc.id) == "logged_in"
        assert get_account_row(state, acc.id).last_login_at is not None
        assert events_for(state, acc.id).count("login_completed") == 1

    async def test_check_on_external_page_never_reports_logged_in(self, state, pw):
        acc = add_account(state, "ext@atomicmail.io")
        await open_fresh(state, acc.id)
        page = pw.last_context.page
        page.url = "https://example.com/phishing"
        page.has_password = False
        assert await check_fresh(state, acc.id) == "auth_required"
        assert account_status(state, acc.id) != "logged_in"

    async def test_close_account_returns_bool_and_forgets_context(self, state, pw):
        acc = add_account(state, "close@atomicmail.io")
        await open_fresh(state, acc.id)
        ctx = state.browser.get(acc.id)
        assert await session_service.close_account(acc, state.browser) is True
        assert ctx.context.closed is True
        assert state.browser.get(acc.id) is None
        assert await session_service.close_account(acc, state.browser) is False


def pw_filled(state) -> list:
    ctx = state.browser.active()[0] if state.browser.active() else None
    return ctx.page.filled if ctx is not None else []


# --------------------------------------------------------------------------- web flow


@pytest.fixture
def web(make_client, pw, memory_keyring):
    with make_client(settings=make_settings(), browser_factory=pw, keyring_backend=memory_keyring) as client:
        yield client


def state_of(client):
    return client.app.state.amm


def test_web_open_sets_not_logged_in_and_logs_events(web, pw):
    state = state_of(web)
    acc = add_account(state, "web@atomicmail.io")
    resp = csrf_post(web, f"/sessions/{acc.id}/open")
    assert resp.status_code == 303
    assert "level=error" not in resp.headers["location"]
    assert get_account_row(state, acc.id).status == "not_logged_in"
    assert "login_initiated" in events_for(state, acc.id)
    assert "browser_opened" in events_for(state, acc.id)
    assert len(pw.launched) == 1


def test_web_check_transitions_to_logged_in_then_session_expired(web, pw):
    state = state_of(web)
    acc = add_account(state, "flow@atomicmail.io")
    csrf_post(web, f"/sessions/{acc.id}/open")
    page = pw.last_context.page
    page.url = INBOX_URL
    page.has_password = False
    csrf_post(web, f"/sessions/{acc.id}/check")
    row = get_account_row(state, acc.id)
    assert row.status == "logged_in" and row.last_login_at is not None
    assert events_for(state, acc.id).count("login_completed") == 1

    page.url = LOGIN_PAGE_URL
    page.has_password = True
    csrf_post(web, f"/sessions/{acc.id}/check")
    assert get_account_row(state, acc.id).status == "session_expired"
    assert events_for(state, acc.id).count("session_expired") == 1


def test_web_fill_with_stored_credential_never_leaks_password(web, pw):
    state = state_of(web)
    acc = add_account(state, "webfill@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = csrf_post(web, f"/sessions/{acc.id}/fill")
    assert resp.status_code == 303
    target = resp.headers["location"]
    page = pw.last_context.page
    assert (PASSWORD_SELECTOR, TEST_PASSWORD) in page.filled
    # Follow the redirect target (and raw response text/location) and make sure no password leaks.
    after = web.get(target)
    assert TEST_PASSWORD not in resp.text
    assert TEST_PASSWORD not in target
    assert TEST_PASSWORD not in after.text
    with state.sessions() as db:
        assert all(TEST_PASSWORD not in r.message for r in db.scalars(select(ActivityLog)).all())


def test_web_fill_without_credential_redirects_with_error(web):
    state = state_of(web)
    acc = add_account(state, "webnocred@atomicmail.io")
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = csrf_post(web, f"/sessions/{acc.id}/fill")
    assert resp.status_code == 303
    assert "level=error" in resp.headers["location"]
    assert get_account_row(state, acc.id).status != "logged_in"


def test_web_open_disabled_account_errors_and_keeps_status(web, pw):
    state = state_of(web)
    acc = add_account(state, "weboff@atomicmail.io", enabled=False)
    resp = csrf_post(web, f"/sessions/{acc.id}/open")
    assert resp.status_code == 303
    assert "level=error" in resp.headers["location"]
    assert get_account_row(state, acc.id).status == "saved"
    assert pw.launched == []


def test_web_open_browser_failure_redirects_with_error_and_sets_error_status(web, pw):
    state = state_of(web)
    acc = add_account(state, "webfail@atomicmail.io")
    pw.launch_error = RuntimeError("cannot launch")
    resp = csrf_post(web, f"/sessions/{acc.id}/open")
    assert resp.status_code == 303
    assert "level=error" in resp.headers["location"]
    assert get_account_row(state, acc.id).status == "error"
    assert "login_failed" in events_for(state, acc.id)


def test_web_close_reset_and_close_all(web, pw):
    state = state_of(web)
    a = add_account(state, "a@atomicmail.io")
    b = add_account(state, "b@atomicmail.io")
    for acc in (a, b):
        csrf_post(web, f"/sessions/{acc.id}/open")
    assert len(state.browser.active()) == 2

    resp = csrf_post(web, f"/sessions/{a.id}/close")
    assert resp.status_code == 303
    assert state.browser.get(a.id) is None
    assert state.browser.get(b.id) is not None

    resp = csrf_post(web, "/sessions/close-all")
    assert resp.status_code == 303
    assert state.browser.active() == []

    csrf_post(web, f"/sessions/{a.id}/open")
    resp = csrf_post(web, f"/sessions/{a.id}/reset")
    assert resp.status_code == 303
    # reset either closes the context or recreates the profile; the account must not stay logged in / running stale
    assert get_account_row(state, a.id).status in ("saved", "not_logged_in", "auth_required")


def test_web_sessions_status_json(web, pw):
    state = state_of(web)
    acc = add_account(state, "status@atomicmail.io")
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = csrf_get(web, "/sessions/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["open_ids"] == [acc.id]
    assert str(acc.id) in data["statuses"] or acc.id in data["statuses"]
    assert data["statuses"][str(acc.id) if str(acc.id) in data["statuses"] else acc.id] == "not_logged_in"

    csrf_post(web, f"/sessions/{acc.id}/close")
    data2 = csrf_get(web, "/sessions/status").json()
    assert data2["open_ids"] == []
    assert data2["statuses"] == {}


def test_web_sessions_page_lists_accounts(web):
    state = state_of(web)
    add_account(state, "listing@atomicmail.io")
    resp = csrf_get(web, "/sessions")
    assert resp.status_code == 200
    assert "listing@atomicmail.io" in resp.text


def test_web_sessions_page_offers_auto_sign_in_only_for_open_accounts_with_a_credential(web, pw):
    state = state_of(web)
    with_cred = add_account(state, "withcred@atomicmail.io")
    without_cred = add_account(state, "nocredlisting@atomicmail.io")
    save_password(state, with_cred, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{with_cred.id}/open")
    csrf_post(web, f"/sessions/{without_cred.id}/open")
    resp = csrf_get(web, "/sessions")
    assert resp.status_code == 200
    assert f'action="/sessions/{with_cred.id}/login"' in resp.text
    assert f'action="/sessions/{without_cred.id}/login"' not in resp.text


def test_web_auto_login_requires_csrf(web, pw):
    state = state_of(web)
    acc = add_account(state, "autocsrf@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = web.post(f"/sessions/{acc.id}/login", data={}, follow_redirects=False)
    assert resp.status_code == 403
    assert "login_auto_started" not in events_for(state, acc.id)


def test_web_auto_login_happy_path_redirects_with_success_and_no_password_leak(web, pw):
    state = state_of(web)
    pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
    acc = add_account(state, "webauto@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{acc.id}/open")
    state.browser.submit_pause_ms = 1
    resp = csrf_post(web, f"/sessions/{acc.id}/login", data={"next": f"/accounts/{acc.id}"})
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "success"
    assert "Signed in with the stored credential" in msg
    row = get_account_row(state, acc.id)
    assert row.status == "logged_in" and row.last_login_at is not None
    assert "login_completed" in events_for(state, acc.id)
    after = web.get(resp.headers["location"])
    assert TEST_PASSWORD not in resp.headers["location"] and TEST_PASSWORD not in after.text
    assert_no_password_leak(state)


def test_web_auto_login_rejected_flashes_the_site_message_as_warning(web, pw):
    state = state_of(web)
    pw.default_page_hook = atomic_page_hook(show_login_error=True, inbox_url="")
    acc = add_account(state, "webreject@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = csrf_post(web, f"/sessions/{acc.id}/login")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "warning"
    assert "Auto sign in stopped" in msg and "Incorrect password or username" in msg
    assert TEST_PASSWORD not in msg
    row = get_account_row(state, acc.id)
    assert row.status == "auth_required"
    assert "Incorrect password or username" in row.status_detail
    assert events_for(state, acc.id)[-1] == "login_failed"
    assert_no_password_leak(state)


def test_web_auto_login_submitted_unconfirmed_flashes_warning(web, pw):
    state = state_of(web)
    state.browser.inbox_timeout_s = 0.05
    pw.default_page_hook = atomic_page_hook(inbox_url="")
    acc = add_account(state, "websubmit@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = csrf_post(web, f"/sessions/{acc.id}/login")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "warning"
    assert "did not load" in msg and "Press Check status" in msg
    assert events_for(state, acc.id)[-1] == "login_auto_unconfirmed"


def test_web_auto_login_manual_pause_flashes_warning(web, pw):
    state = state_of(web)
    state.browser.step_timeout_ms = 60
    pw.default_page_hook = atomic_page_hook(atomic_username=False)
    acc = add_account(state, "webmanual@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = csrf_post(web, f"/sessions/{acc.id}/login")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "warning"
    assert "Paused for a manual step" in msg and "CAPTCHA / MFA" in msg
    assert events_for(state, acc.id)[-1] == "login_auto_paused"


def test_web_auto_login_without_credential_flashes_error(web, pw):
    state = state_of(web)
    acc = add_account(state, "webnocred2@atomicmail.io")
    csrf_post(web, f"/sessions/{acc.id}/open")
    resp = csrf_post(web, f"/sessions/{acc.id}/login")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "error"
    assert "No stored credential" in msg
    assert "login_auto_started" not in events_for(state, acc.id)


def test_web_open_and_login_opens_a_closed_account_then_signs_in(web, pw):
    state = state_of(web)
    state.browser.submit_pause_ms = 1
    pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
    acc = add_account(state, "webopenlogin@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    resp = csrf_post(web, f"/sessions/{acc.id}/open-and-login", data={"next": "/accounts"})
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "success" and "Signed in with the stored credential" in msg
    assert resp.headers["location"].startswith("/accounts?")
    row = get_account_row(state, acc.id)
    assert row.status == "logged_in" and row.last_login_at is not None
    assert len(pw.launched) == 1
    assert events_for(state, acc.id)[-1] == "login_completed"
    assert_no_password_leak(state)


def test_web_open_and_login_relogin_clears_cookies_before_signing_in_again(web, pw):
    state = state_of(web)
    state.browser.submit_pause_ms = 1
    # The account's saved session is valid: opening it lands on the mailbox and marks it logged in.
    pw.use_logged_in_inbox()
    pw.page_url = pw.logged_in_url = MAILBOX_URL
    acc = add_account(state, "webresign@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    csrf_post(web, f"/sessions/{acc.id}/open")
    assert get_account_row(state, acc.id).status == "logged_in"
    # Re-sign in: the profile now shows the sign-in form only after its cookies are cleared.
    page = pw.last_context.page
    page.logged_in_url = None
    page.login_url = "https://atomicmail.io/app/auth/sign-in"
    page.has_password = True
    page.atomic = True
    page.atomic_step = 1
    page.inbox_url = MAILBOX_URL + "?relogin=1"
    resp = csrf_post(web, f"/sessions/{acc.id}/open-and-login")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "success" and "Signed in with the stored credential" in msg
    assert pw.last_context.clear_cookies_calls == 1
    assert (ATOMIC_USERNAME, "webresign@atomicmail.io") in page.filled
    assert (ATOMIC_PASSWORD, TEST_PASSWORD) in page.filled
    assert "login_auto_started" in events_for(state, acc.id)
    assert get_account_row(state, acc.id).status == "logged_in"
    assert_no_password_leak(state)


def test_web_open_and_login_without_credential_flashes_error(web, pw):
    state = state_of(web)
    acc = add_account(state, "webopenlogin-nocred@atomicmail.io")
    resp = csrf_post(web, f"/sessions/{acc.id}/open-and-login")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "error" and "No stored credential" in msg
    assert "login_auto_started" not in events_for(state, acc.id)


def test_web_open_and_login_requires_csrf(web, pw):
    state = state_of(web)
    acc = add_account(state, "webopenlogin-csrf@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    resp = web.post(f"/sessions/{acc.id}/open-and-login", data={}, follow_redirects=False)
    assert resp.status_code == 403
    assert pw.launched == []


def test_web_accounts_page_menu_offers_sign_in_or_re_sign_in(web, pw):
    state = state_of(web)
    a = add_account(state, "menu-a@atomicmail.io")
    b = add_account(state, "menu-b@atomicmail.io")
    csrf_post(web, f"/sessions/{a.id}/open")
    with state.sessions() as db:
        acct_b = account_service.get_account(db, b.id)
        acct_b.status = AccountStatus.LOGGED_IN.value
        db.commit()
    resp = csrf_get(web, "/accounts")
    assert resp.status_code == 200
    assert f'action="/sessions/{a.id}/open-and-login"' in resp.text
    assert f'action="/sessions/{b.id}/open-and-login"' in resp.text
    menu_a = resp.text[resp.text.find(f'action="/sessions/{a.id}/open-and-login"'):]
    assert re.search(r">\s*Sign in\s*</button>", menu_a)
    menu_b = resp.text[resp.text.find(f'action="/sessions/{b.id}/open-and-login"'):]
    assert re.search(r">\s*Re-sign in\s*</button>", menu_b)


def test_web_auto_login_without_open_context_flashes_error(web):
    state = state_of(web)
    acc = add_account(state, "webclosed@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    resp = csrf_post(web, f"/sessions/{acc.id}/login")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "error"
    assert "Open the account first" in msg
    assert "login_auto_started" not in events_for(state, acc.id)


def test_web_sweep_closes_inactive(web, pw):
    state = state_of(web)
    acc = add_account(state, "sweep@atomicmail.io")
    csrf_post(web, f"/sessions/{acc.id}/open")
    ctx = state.browser.get(acc.id)
    ctx.last_used = time.time() - state.settings.session_inactivity_timeout_min * 60 - 60
    resp = csrf_post(web, "/sessions/sweep")
    assert resp.status_code == 303
    assert state.browser.get(acc.id) is None


def test_web_sessions_require_csrf(web, pw):
    state = state_of(web)
    acc = add_account(state, "csrf@atomicmail.io")
    resp = web.post(f"/sessions/{acc.id}/open", follow_redirects=False)
    assert resp.status_code == 403
    assert pw.launched == []
