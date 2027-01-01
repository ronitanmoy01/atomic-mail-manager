"""Sign-in workflow (session_service) plus the same flow over HTTP (sessions router)."""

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

    async def test_saved_browser_state_does_not_hold_the_sqlite_write_lock(self, state, pw):
        """A parallel sign-in worker logs while this one awaits save_state; that write must not time out."""
        import sqlite3

        pw.use_logged_in_inbox()
        acc = add_account(state, "lockfree@atomicmail.io")
        real_save = state.browser.save_state

        async def save_and_probe(account_id, **kwargs):
            con = sqlite3.connect(state.paths.db, timeout=0.2)
            try:
                con.execute(
                    "INSERT INTO activity_logs (ts, event, message, level) "
                    "VALUES ('2026-01-01 00:00:00', 'probe', '', 'info')"
                )
                con.commit()
            finally:
                con.close()
            return await real_save(account_id, **kwargs)

        state.browser.save_state = save_and_probe
        result = await open_fresh(state, acc.id)
        assert result["state"] == "logged_in"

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

    async def test_open_after_the_window_was_closed_uses_a_fresh_page(self, state, pw):
        pw.use_logged_in_inbox()
        acc = add_account(state, "closedwin@atomicmail.io")
        assert (await open_fresh(state, acc.id))["state"] == "logged_in"
        assert state.browser.states.exists(acc.profile_id)

        # The user closes the browser window: the dead page still says it is on the mailbox.
        pw.last_context.page.closed = True
        pw.has_password = True
        pw.logged_in_url = None
        pw.page_url = "about:blank"
        result = await open_fresh(state, acc.id)
        assert result["state"] == "auth_required"
        assert result["url"] == "https://atomicmail.io/app/auth/sign-in"
        assert len(pw.contexts) == 2
        reopened = state.browser.get(acc.id)
        assert reopened.page is pw.contexts[1].page
        assert reopened.state_restored is True

    async def test_open_navigation_hitting_a_closed_target_reopens_once(self, state, pw):
        acc = add_account(state, "midclose@atomicmail.io")
        made = []

        def factory(**options):
            ctx = pw.make_default_context(**options)
            made.append(ctx)
            if len(made) == 1:
                ctx.page.goto_error = RuntimeError("Page.goto: Target page, context or browser has been closed")
            return ctx

        pw.context_factory = factory
        result = await open_fresh(state, acc.id)
        assert result["state"] == "auth_required"
        assert len(pw.contexts) == 2
        assert state.browser.get(acc.id).page is pw.contexts[1].page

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


    async def test_open_logged_in_contexts_are_never_evicted_or_closed_by_a_bulk_run(self, state, pw):
        state.browser.update_settings(make_settings(max_active_contexts=2))
        pw.use_logged_in_inbox()
        old = add_account(state, "keepopen@atomicmail.io")
        assert (await open_fresh(state, old.id))["state"] == "logged_in"
        old_ctx = state.browser.get(old.id)
        assert old_ctx is not None

        # New accounts sign in on the sign-in form; the existing logged-in context must survive untouched.
        pw.page_url, pw.has_password, pw.logged_in_url, pw.login_url = "about:blank", True, None, LOGIN_URL
        pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
        state.browser.submit_pause_ms = 1
        fresh = [add_account(state, f"newin{i}@atomicmail.io") for i in range(3)]
        for acc in fresh:
            save_password(state, acc, TEST_PASSWORD)
        with state.sessions() as db:
            accounts = [account_service.get_account(db, a.id) for a in fresh]
            outcome = await session_service.auto_login_imported(db, state.browser, state.credentials, accounts)
        assert outcome == {"signed_in": 3, "attention": 0}
        assert state.browser.get(old.id) is old_ctx and old_ctx.context.closed is False
        assert old_ctx.busy is False
        assert account_status(state, old.id) == "logged_in"
        assert [c.account_id for c in state.browser.active()] == [old.id]  # every bulk context was closed
        assert all(ctx.closed for ctx in pw.contexts[1:])

    async def test_bulk_signs_in_an_already_open_account_in_place_and_leaves_it_open(self, state, pw):
        pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
        state.browser.submit_pause_ms = 1
        acc = add_account(state, "alreadyopen@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)
        await open_fresh(state, acc.id)
        ctx = state.browser.get(acc.id)
        assert ctx is not None and account_status(state, acc.id) == "not_logged_in"
        with state.sessions() as db:
            accounts = [account_service.get_account(db, acc.id)]
            outcome = await session_service.auto_login_imported(db, state.browser, state.credentials, accounts)
        assert outcome == {"signed_in": 1, "attention": 0}
        assert account_status(state, acc.id) == "logged_in"
        assert state.browser.get(acc.id) is ctx and ctx.context.closed is False
        assert ctx.busy is False
        assert len(pw.contexts) == 1

    async def test_bulk_is_blocked_when_open_sessions_already_use_every_slot(self, state, pw):
        state.browser.update_settings(make_settings(max_active_contexts=1))
        pw.use_logged_in_inbox()
        old = add_account(state, "fillslot@atomicmail.io")
        await open_fresh(state, old.id)
        new = add_account(state, "waitslot@atomicmail.io")
        save_password(state, new, TEST_PASSWORD)
        with state.sessions() as db:
            accounts = [account_service.get_account(db, new.id)]
            outcome = await session_service.auto_login_imported(db, state.browser, state.credentials, accounts)
        assert outcome == {"signed_in": 0, "attention": 1, "blocked": True}
        assert state.browser.is_alive(old.id)
        assert state.browser.get(new.id) is None
        assert account_status(state, new.id) == "saved"
        assert len(pw.contexts) == 1

    async def test_bulk_releases_its_context_when_closing_cannot_save_state(self, state, pw, monkeypatch):
        state.browser.submit_pause_ms = 1
        pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
        acc = add_account(state, "leakfix@atomicmail.io")
        save_password(state, acc, TEST_PASSWORD)

        async def failing_close(account_id, **kwargs):
            raise BrowserError("Could not read the browser state: kept open.")

        monkeypatch.setattr(state.browser, "close", failing_close)
        with state.sessions() as db:
            accounts = [account_service.get_account(db, acc.id)]
            outcome = await session_service.auto_login_imported(db, state.browser, state.credentials, accounts)
        assert outcome == {"signed_in": 1, "attention": 0}
        assert state.browser.active() == []  # released, not left stuck in busy state
        assert all(ctx.closed for ctx in pw.contexts)


class TestCheckAndClose:
    async def test_open_with_failed_navigation_navigates_again_on_retry(self, state, pw):
        acc = add_account(state, "blankretry@atomicmail.io")
        pw.default_page_hook = lambda page: setattr(page, "goto_error", RuntimeError("net::ERR_INTERNET_DISCONNECTED"))
        with pytest.raises(BrowserError):
            await open_fresh(state, acc.id)
        page = state.browser.get(acc.id).page
        assert page.url == "about:blank"
        page.goto_error = None  # the network / site came back
        page.goto_calls.clear()
        result = await open_fresh(state, acc.id)
        assert page.goto_calls == [MAILBOX_ENTRY_URL]
        assert result["state"] == "auth_required"
        assert page.bring_to_front_calls == 0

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


# --------------------------------------------------------------------------- web flow


@pytest.fixture
def web(make_client, pw, memory_keyring):
    with make_client(settings=make_settings(), browser_factory=pw, keyring_backend=memory_keyring) as client:
        browser = client.app.state.amm.browser
        browser.step_timeout_ms = 60
        browser.settle_timeout_s = 0.05
        browser.inbox_timeout_s = 0.05
        browser.submit_pause_ms = 1
        yield client


def state_of(client):
    return client.app.state.amm


def test_web_open_without_credential_opens_the_browser_then_flashes_error(web, pw):
    state = state_of(web)
    acc = add_account(state, "web@atomicmail.io")
    resp = csrf_post(web, f"/sessions/{acc.id}/open")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "error" and "No stored credential" in msg
    assert get_account_row(state, acc.id).status == "not_logged_in"
    assert "login_initiated" in events_for(state, acc.id)
    assert "browser_opened" in events_for(state, acc.id)
    assert "login_auto_started" not in events_for(state, acc.id)
    assert len(pw.launched) == 1


def test_web_open_with_stored_credential_signs_in_automatically(web, pw):
    state = state_of(web)
    pw.default_page_hook = atomic_page_hook(inbox_url=MAILBOX_URL)
    acc = add_account(state, "webopenauto@atomicmail.io")
    save_password(state, acc, TEST_PASSWORD)
    resp = csrf_post(web, f"/sessions/{acc.id}/open")
    assert resp.status_code == 303
    msg, level = flash_params(resp)
    assert level == "success" and "Signed in with the stored credential" in msg
    row = get_account_row(state, acc.id)
    assert row.status == "logged_in" and row.last_login_at is not None
    page = pw.last_context.page
    assert (ATOMIC_USERNAME, "webopenauto@atomicmail.io") in page.filled
    assert (ATOMIC_PASSWORD, TEST_PASSWORD) in page.filled
    assert TEST_PASSWORD not in msg and TEST_PASSWORD not in resp.headers["location"]
    assert_no_password_leak(state)


def test_web_fill_route_and_button_are_removed(web):
    state = state_of(web)
    acc = add_account(state, "webfill@atomicmail.io")
    resp = csrf_post(web, f"/sessions/{acc.id}/fill")
    assert resp.status_code == 404
    detail = csrf_get(web, f"/accounts/{acc.id}")
    assert detail.status_code == 200
    assert "Fill login form" not in detail.text
    assert f'action="/sessions/{acc.id}/fill"' not in detail.text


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
    started = events_for(state, acc.id).count("login_auto_started")
    resp = web.post(f"/sessions/{acc.id}/login", data={}, follow_redirects=False)
    assert resp.status_code == 403
    assert events_for(state, acc.id).count("login_auto_started") == started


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
    assert msg.startswith("Paused:") and "CAPTCHA / MFA" in msg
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
