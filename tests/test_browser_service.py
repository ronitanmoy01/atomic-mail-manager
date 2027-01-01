"""BrowserService against the fake Playwright: shared browser, isolated contexts, encrypted state, eviction, sweep, classification."""

from __future__ import annotations

import json
import time

import pytest
from conftest import (
    LOGIN_URL,
    MAILBOX_ENTRY_URL,
    MAILBOX_LOADING_URL,
    MAILBOX_URL,
    SIGNIN_URL,
    FakeBrowser,
    FakePlaywright,
    make_settings,
)

from app.security import MasterKey
from app.services.browser_service import (
    BrowserService,
    approved_credential_origin,
    classify_page,
    host_matches,
    inbox_loaded,
    mailbox_settled,
)
from app.services.browser_state import BrowserStateStore, delete_state_file, state_path
from app.services.errors import BrowserError

INBOX_URL = "https://atomicmail.io/app/inbox"


@pytest.fixture
def state_store(tmp_path) -> BrowserStateStore:
    return BrowserStateStore(tmp_path / "states", MasterKey(tmp_path / "master.key"))


@pytest.fixture
def fake_pw() -> FakePlaywright:
    return FakePlaywright()


@pytest.fixture
def browser(state_store, fake_pw) -> BrowserService:
    return BrowserService(state_store, make_settings(browser_headless=True), playwright_factory=fake_pw)


# --------------------------------------------------------------------------- pure helpers


class TestClassifyPage:
    @pytest.mark.parametrize(
        ("url", "has_password"),
        [
            ("https://atomicmail.io/login", True),
            ("https://atomicmail.io/inbox", True),  # password field wins even on an inbox URL
            ("https://atomicmail.io/inbox", True),
        ],
    )
    def test_password_field_always_auth_required(self, url, has_password):
        assert classify_page(url, has_password, LOGIN_URL) == "auth_required"

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://atomicmail.io/inbox", "logged_in"),
            ("https://atomicmail.io/mail/u/0", "logged_in"),
            ("https://mail.atomicmail.io/inbox", "logged_in"),
            ("https://atomicmail.io/", "auth_required"),
            ("https://atomicmail.io", "auth_required"),
            ("https://atomicmail.io/login", "auth_required"),
            ("https://atomicmail.io/signin", "auth_required"),
            ("https://atomicmail.io/auth/step", "auth_required"),
            ("https://login.atomicmail.io/", "auth_required"),
            ("https://auth.atomicmail.io/", "auth_required"),
            ("https://example.com/foo", "auth_required"),
            ("https://atomicmail.io.evil.com/inbox", "auth_required"),
            ("https://evil.com/?next=https://atomicmail.io/inbox", "auth_required"),
            ("about:blank", "auth_required"),
            ("", "auth_required"),
            ("http://atomicmail.io/inbox", "auth_required"),  # non-https is not trusted as logged in
            ("https://atomicmail.io/logout", "auth_required"),
            ("https://atomicmail.io/login?next=/inbox", "auth_required"),
        ],
    )
    def test_url_based_classification(self, url, expected):
        assert classify_page(url, False, LOGIN_URL) == expected

    def test_trailing_slash_variants_of_inbox(self):
        assert classify_page("https://atomicmail.io/inbox/", False, LOGIN_URL) == "logged_in"

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://atomicmail.io/app/inbox", "logged_in"),
            ("https://atomicmail.io/app/mail", "logged_in"),
            ("https://atomicmail.io/app/mailbox/6b2d70e5230843441fccfe13", "logged_in"),
            # Transient routes: the site has not confirmed the session yet.
            ("https://atomicmail.io/app", "auth_required"),
            ("https://atomicmail.io/app/mailbox", "auth_required"),
            ("https://atomicmail.io/app/mailbox/", "auth_required"),
            ("https://atomicmail.io/app/mailbox/loading", "auth_required"),
            ("https://atomicmail.io/app/auth/sign-in", "auth_required"),
            ("https://atomicmail.io/app/auth/sign-in/", "auth_required"),
            ("https://atomicmail.io/app/auth/sign-up", "auth_required"),
        ],
    )
    def test_app_paths(self, url, expected):
        assert classify_page(url, False, SIGNIN_URL) == expected
        assert classify_page(url, False, LOGIN_URL) == expected


class TestInboxLoaded:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://atomicmail.io/app/auth/sign-in", False),
            ("https://atomicmail.io/app/auth/sign-up", False),
            ("https://atomicmail.io/app", True),
            ("https://atomicmail.io/app/inbox", True),
            ("https://atomicmail.io/inbox", False),
            ("about:blank", False),
            ("", False),
        ],
    )
    def test_inbox_loaded(self, url, expected):
        assert inbox_loaded(url) is expected

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://atomicmail.io/app/mailbox/6b2d70e5230843441fccfe13", True),
            ("https://atomicmail.io/app/inbox", True),
            ("https://atomicmail.io/app/mailbox/loading", False),
            ("https://atomicmail.io/app/mailbox/", False),
            ("https://atomicmail.io/app/mailbox", False),
            ("https://atomicmail.io/app", False),
            ("https://atomicmail.io/app/auth/sign-in", False),
            ("about:blank", False),
        ],
    )
    def test_mailbox_settled(self, url, expected):
        assert mailbox_settled(url) is expected


class TestHostMatches:
    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://atomicmail.io/inbox", True),
            ("https://mail.atomicmail.io/inbox", True),
            ("https://ATOMICMAIL.IO/inbox", True),
            ("https://atomicmail.io.evil.com/", False),
            ("https://evil-atomicmail.io/", False),
            ("https://example.com/", False),
            ("about:blank", False),
            ("", False),
        ],
    )
    def test_host_matches(self, url, expected):
        assert host_matches(url, LOGIN_URL) is expected

    def test_www_prefix_on_configured_base(self):
        assert host_matches("https://atomicmail.io/inbox", "https://www.atomicmail.io/") is True


# --------------------------------------------------------------------------- open / profile dirs


class TestOpen:
    async def test_open_launches_one_shared_browser_and_an_isolated_context(self, browser, fake_pw, state_store):
        ctx = await browser.open(1, "account_001")
        assert len(fake_pw.launched) == 1
        options = fake_pw.launched[0]
        assert options["headless"] is True
        assert options["args"] == ["--no-first-run", "--no-default-browser-check"]
        assert "user_data_dir" not in options  # no persistent Chromium profile per account
        assert len(fake_pw.browsers) == 1
        assert fake_pw.browsers[0].new_context_calls == [{}]  # no saved state yet
        assert ctx.account_id == 1
        assert ctx.context is fake_pw.contexts[0]
        assert ctx.page is fake_pw.contexts[0].pages[0]
        assert ctx.opened_at <= ctx.last_used
        assert ctx.state_restored is False
        assert not state_store.exists("account_001")  # nothing written until state is saved

    async def test_page_close_event_re_attaches_or_forgets_the_context(self, browser, fake_pw):
        first = await browser.open(1, "account_001")
        extra = await first.context.new_page()
        # The tracked tab closes but the context still has another tab: re-attach to it.
        first.page.closed = True
        browser._page_closed(first, first.page)
        assert browser.get(1) is first
        assert first.page is extra and first.page.closed is False
        # The last tab closes: the context is forgotten (no longer shown as "browser open").
        extra.closed = True
        first.context.pages[:] = []
        browser._page_closed(first, extra)
        assert browser.get(1) is None

    async def test_is_alive_false_after_window_close(self, browser, fake_pw):
        ctx = await browser.open(1, "account_001")
        assert browser.is_alive(1) is True
        ctx.page.closed = True
        assert browser.is_alive(1) is False
        assert browser.is_alive(99) is False

    async def test_open_after_the_window_was_closed_opens_a_fresh_context(self, browser, fake_pw):
        first = await browser.open(1, "account_001")
        first.page.url = MAILBOX_URL
        first.context.saved_storage = {"cookies": [{"name": "sid", "value": "acct-1-session"}], "origins": []}
        await browser.save_state(1)
        # The user closes the window: the page is closed even if no close event reached us.
        first.page.closed = True
        again = await browser.open(1, "account_001")
        assert again is not first
        assert again.page.closed is False
        assert again.state_restored is True  # saved state is restored from the encrypted file
        assert browser.get(1) is again
        assert len(fake_pw.launched) == 1  # the shared browser was still running

    async def test_repeated_open_reuses_launched_context(self, browser, fake_pw):
        first = await browser.open(1, "account_001")
        first.last_used = 123.0
        second = await browser.open(1, "account_001")
        assert second is first
        assert first.last_used > 123.0  # touched on reuse
        assert len(fake_pw.launched) == 1
        assert fake_pw.start_calls == 1
        assert len(browser.active()) == 1

    async def test_two_accounts_get_distinct_contexts_from_one_browser(self, browser, fake_pw, state_store):
        await browser.open(1, "account_001")
        a = browser.get(1)
        await browser.open(2, "account_002")
        b = browser.get(2)
        assert a.context is not b.context
        assert a.page is not b.page
        assert a.context.pages[0] is not b.context.pages[0]
        assert len(fake_pw.launched) == 1  # one shared Chromium process
        assert len(fake_pw.browsers[0].new_context_calls) == 2
        assert {c.account_id for c in browser.active()} == {1, 2}
        assert not state_store.exists("account_001") and not state_store.exists("account_002")

    async def test_get_returns_none_for_unknown_and_touch_is_noop(self, browser):
        assert browser.get(42) is None
        browser.touch(42)

    async def test_get_and_active(self, browser):
        assert browser.active() == []
        a = await browser.open(1, "account_001")
        b = await browser.open(2, "account_002")
        assert browser.get(1) is a
        # active() is sorted by last_used desc
        b.last_used = a.last_used + 100
        assert [c.account_id for c in browser.active()] == [2, 1]

    async def test_open_missing_executable_raises_without_launching(self, state_store, tmp_path, fake_pw):
        settings = make_settings(browser_headless=True, browser_executable=str(tmp_path / "nope" / "chrome.exe"))
        browser = BrowserService(state_store, settings, playwright_factory=fake_pw)
        with pytest.raises(BrowserError, match="Browser executable not found"):
            await browser.open(1, "account_001")
        assert fake_pw.launched == []
        assert fake_pw.start_calls == 0
        assert browser.active() == []

    async def test_open_with_existing_executable_passes_executable_path(self, state_store, fake_pw, tmp_path):
        exe = tmp_path / "chrome.exe"
        exe.write_bytes(b"")
        browser = BrowserService(
            state_store, make_settings(browser_headless=True, browser_executable=str(exe)), playwright_factory=fake_pw
        )
        await browser.open(1, "account_001")
        assert fake_pw.launched[0]["executable_path"] == str(exe)
        assert len(fake_pw.launched) == 1  # the configured executable is used as-is, no fallback

    async def test_open_launch_failure_becomes_browser_error(self, browser, fake_pw, monkeypatch):
        monkeypatch.setattr("app.services.browser_service.installed_browser_paths", lambda: [])
        fake_pw.launch_error = RuntimeError("Executable doesn't exist at ...\nsecond line")
        with pytest.raises(BrowserError, match="Could not start browser: Executable doesn't exist"):
            await browser.open(1, "account_001")
        assert browser.active() == []
        fake_pw.launch_error = RuntimeError("boom\nmore detail")
        with pytest.raises(BrowserError, match="Could not start browser: boom"):
            await browser.open(1, "account_001")

    async def test_bundled_launch_failure_falls_back_to_an_installed_browser(self, state_store, fake_pw, monkeypatch):
        chrome = state_store.states_dir / "chrome.exe"
        chrome.parent.mkdir(parents=True, exist_ok=True)
        chrome.write_bytes(b"")
        monkeypatch.setattr("app.services.browser_service.installed_browser_paths", lambda: [chrome])
        calls: list[dict] = []

        class Type:
            async def launch(self, **options):
                calls.append(options)
                if "executable_path" not in options:
                    raise RuntimeError("BrowserType.launch: Target page, context or browser has been closed")
                return FakeBrowser(fake_pw, options)

        class PW:
            chromium = Type()

            async def stop(self):
                pass

        pw = PW()
        browser = BrowserService(state_store, make_settings(browser_headless=False), playwright_factory=lambda: _coro(pw))
        ctx = await browser.open(1, "account_001")
        assert ctx is not None
        assert calls[0].get("executable_path") is None
        assert calls[1]["executable_path"] == str(chrome)
        assert calls[1]["headless"] is False

    async def test_all_launch_attempts_failing_reports_actionable_error(self, state_store, fake_pw, monkeypatch):
        chrome = state_store.states_dir / "chrome.exe"
        chrome.parent.mkdir(parents=True, exist_ok=True)
        chrome.write_bytes(b"")
        monkeypatch.setattr("app.services.browser_service.installed_browser_paths", lambda: [chrome])
        fake_pw.launch_error = RuntimeError(
            "BrowserType.launch: Target page, context or browser has been closed\nCall log: ..."
        )
        browser = BrowserService(state_store, make_settings(browser_headless=False), playwright_factory=fake_pw)
        with pytest.raises(BrowserError) as info:
            await browser.open(1, "account_001")
        message = str(info.value)
        assert "Could not start browser: BrowserType.launch: Target page, context or browser has been closed" in message
        assert "Browser executable in Settings" in message
        assert len(fake_pw.launched) == 2  # bundled Chromium, then the installed browser
        assert fake_pw.browsers == []

    async def test_factory_used_only_once(self, browser, fake_pw):
        await browser.open(1, "account_001")
        await browser.open(2, "account_002")
        assert fake_pw.start_calls == 1

    async def test_headless_flag_follows_settings(self, state_store, fake_pw):
        browser = BrowserService(state_store, make_settings(browser_headless=False), playwright_factory=fake_pw)
        await browser.open(1, "account_001")
        assert fake_pw.launched[0]["headless"] is False

    async def test_update_settings_changes_future_launches(self, browser, fake_pw):
        browser.update_settings(make_settings(browser_headless=False, max_active_contexts=5))
        await browser.open(1, "account_001")
        assert fake_pw.launched[0]["headless"] is False
        assert browser.settings.max_active_contexts == 5


class TestEviction:
    async def test_max_active_contexts_evicts_oldest_and_saves_its_state(self, state_store, fake_pw):
        settings = make_settings(browser_headless=True, max_active_contexts=2)
        browser = BrowserService(state_store, settings, playwright_factory=fake_pw)
        a = await browser.open(1, "account_001")
        b = await browser.open(2, "account_002")
        saved = {"cookies": [{"name": "sid", "value": "acct-1-session"}], "origins": []}
        a.context.saved_storage = saved
        a.last_used = b.last_used - 50  # make #1 clearly the LRU one
        old_ctx = a.context
        c = await browser.open(3, "account_003")

        assert old_ctx.closed is True
        assert old_ctx.storage_state_calls == [True]  # saved (with IndexedDB) before the context closed
        assert state_store.exists("account_001")
        assert browser.get(1) is None
        assert {x.account_id for x in browser.active()} == {2, 3}
        assert b.context.closed is False and c.context.closed is False
        assert len(fake_pw.launched) == 1  # all three contexts share one browser

        # Re-opening the evicted account restores its saved state into a fresh context.
        again = await browser.open(1, "account_001")
        assert again.context is not old_ctx
        assert again.state_restored is True
        assert again.context.restore_state == saved
        assert fake_pw.browsers[0].new_context_calls[-1] == {"storage_state": saved}
        assert len(fake_pw.launched) == 1

    async def test_eviction_order_uses_last_used_not_open_order(self, state_store, fake_pw):
        browser = BrowserService(state_store, make_settings(browser_headless=True, max_active_contexts=2), playwright_factory=fake_pw)
        a = await browser.open(1, "account_001")
        b = await browser.open(2, "account_002")
        a.last_used = b.last_used + 50  # #1 is now freshest
        await browser.open(3, "account_003")
        assert browser.get(1) is a
        assert browser.get(2) is None
        assert b.context.closed is True

    async def test_busy_open_never_evicts_a_context_at_the_limit(self, state_store, fake_pw):
        browser = BrowserService(state_store, make_settings(browser_headless=True, max_active_contexts=1), playwright_factory=fake_pw)
        first = await browser.open(1, "account_001")
        with pytest.raises(BrowserError, match="Browser session limit"):
            await browser.open(2, "account_002", busy=True)
        assert browser.get(1) is first and first.context.closed is False  # the user's context was not evicted
        assert browser.get(2) is None

    async def test_max_one_keeps_only_latest(self, state_store, fake_pw):
        browser = BrowserService(state_store, make_settings(browser_headless=True, max_active_contexts=1), playwright_factory=fake_pw)
        await browser.open(1, "account_001")
        second = await browser.open(2, "account_002")
        assert browser.get(1) is None and browser.get(2) is second
        assert fake_pw.contexts[0].closed is True

    async def test_busy_context_is_not_evicted_or_swept(self, browser, fake_pw):
        a = await browser.open(1, "account_001", busy=True)
        b = await browser.open(2, "account_002")
        c = await browser.open(3, "account_003")
        a.last_used = b.last_used - 100  # a is the oldest, but it is mid-login
        d = await browser.open(4, "account_004")
        assert browser.get(1) is a and a.context.closed is False  # busy: kept
        assert browser.get(2) is None and b.context.closed is True  # LRU idle one evicted instead
        assert browser.get(3) is c and browser.get(4) is d
        a.last_used = time.time() - 10_000
        closed = await browser.sweep_inactive()
        assert 1 not in closed and a.context.closed is False
        browser.set_busy(1, False)
        assert await browser.sweep_inactive() == [1]

    async def test_eviction_after_settings_reduced(self, browser, fake_pw):
        await browser.open(1, "account_001")
        await browser.open(2, "account_002")
        await browser.open(3, "account_003")
        assert len(browser.active()) == 3
        browser.update_settings(make_settings(browser_headless=True, max_active_contexts=1))
        await browser.open(4, "account_004")
        assert [c.account_id for c in browser.active()] == [4]
        assert sum(1 for c in fake_pw.contexts if c.closed) == 3


class TestCloseAndSweep:
    async def test_close_saves_state_encrypted_and_closes_context(self, browser, state_store, fake_pw):
        ctx = await browser.open(1, "account_001")
        ctx.context.saved_storage = {
            "cookies": [{"name": "sid", "value": "Dummy-Cookie-Value-1", "domain": "atomicmail.io"}],
            "origins": [{"origin": "https://atomicmail.io", "localStorage": [{"name": "pref", "value": "x"}]}],
        }
        assert await browser.close(1) is True
        assert ctx.context.closed is True
        assert ctx.context.storage_state_calls == [True]  # includes IndexedDB
        assert browser.get(1) is None
        assert browser.active() == []
        path = state_store.path_for("account_001")
        assert path.is_file()
        raw = path.read_text(encoding="utf-8")
        assert "Dummy-Cookie-Value-1" not in raw  # encrypted at rest, no plaintext cookie/localStorage
        assert "atomicmail.io" not in raw
        assert json.loads(raw)["format"] == "amm-browser-state"
        assert list(path.parent.glob("*.tmp")) == []  # atomic write left no temp file behind

    async def test_close_unknown_returns_false(self, browser):
        assert await browser.close(99) is False

    async def test_release_drops_the_context_without_saving_again(self, browser, state_store):
        ctx = await browser.open(1, "account_001")
        ctx.context.storage_state_error = RuntimeError("Page crashed")
        assert await browser.release(1) is True
        assert ctx.context.closed is True
        assert ctx.context.storage_state_calls == []  # no second save attempt
        assert browser.get(1) is None
        assert not state_store.exists("account_001")
        assert await browser.release(1) is False

    async def test_close_keeps_context_open_when_state_cannot_be_saved(self, browser, state_store):
        ctx = await browser.open(1, "account_001")
        ctx.context.storage_state_error = RuntimeError("Page crashed")
        with pytest.raises(BrowserError, match="kept open"):
            await browser.close(1)
        assert ctx.context.closed is False
        assert browser.get(1) is ctx
        assert state_store.exists("account_001") is False

    async def test_clear_cookies_drops_only_that_accounts_saved_state(self, browser, state_store):
        ctx = await browser.open(1, "account_001")
        await browser.open(2, "account_002")
        await browser.save_state(1)
        await browser.save_state(2)
        assert state_store.exists("account_001") and state_store.exists("account_002")
        assert await browser.clear_cookies(1) is True
        assert ctx.context.clear_cookies_calls == 1
        assert state_store.exists("account_001") is False
        assert state_store.exists("account_002") is True
        assert await browser.clear_cookies(99) is False

    async def test_reopen_drops_dead_context_and_relaunches_a_crashed_browser(self, browser, state_store, fake_pw):
        first = await browser.open(1, "account_001")
        first.context.saved_storage = {"cookies": [{"name": "sid", "value": "acct-1-session"}], "origins": []}
        await browser.save_state(1)
        fake_pw.browser.crash()
        again = await browser.reopen(1, "account_001")
        assert again is not first
        assert again.state_restored is True
        assert len(fake_pw.launched) == 2
        assert browser.get(1) is again

    async def test_close_forgets_context_even_if_context_close_raises(self, browser, fake_pw):
        ctx = await browser.open(1, "account_001")

        async def boom():
            raise RuntimeError("already gone")

        ctx.context.close = boom
        assert await browser.close(1) is True
        assert browser.get(1) is None

    async def test_close_all_saves_every_state_closes_everything_and_stops_playwright(self, browser, fake_pw, state_store):
        a = await browser.open(1, "account_001")
        b = await browser.open(2, "account_002")
        await browser.close_all()
        assert a.context.closed and b.context.closed
        assert a.context.storage_state_calls == [True] and b.context.storage_state_calls == [True]
        assert browser.active() == []
        assert fake_pw.stopped is True
        assert fake_pw.stop_calls == 1
        assert browser._pw is None
        assert state_store.exists("account_001") and state_store.exists("account_002")

    async def test_close_all_reports_state_save_failure_as_browser_error(self, state_store, fake_pw):
        browser = BrowserService(state_store, make_settings(browser_headless=True), playwright_factory=fake_pw)
        a = await browser.open(1, "account_001")
        b = await browser.open(2, "account_002")
        a.context.storage_state_error = RuntimeError("Page crashed")
        with pytest.raises(BrowserError, match="browser state could not be saved for 1 account"):
            await browser.close_all()
        assert a.context.closed and b.context.closed
        assert browser.active() == []
        assert state_store.exists("account_001") is False
        assert state_store.exists("account_002") is True

    async def test_browser_crash_drops_contexts_and_next_open_relaunches_and_restores(self, browser, fake_pw, state_store):
        ctx = await browser.open(1, "account_001")
        saved = {"cookies": [{"name": "sid", "value": "acct-1-session"}], "origins": []}
        ctx.context.saved_storage = saved
        await browser.save_state(1)
        fake_pw.browser.crash()
        assert browser.get(1) is None
        assert browser.active() == []
        again = await browser.open(1, "account_001")
        assert again is not ctx
        assert again.state_restored is True
        assert again.context.restore_state == saved
        assert len(fake_pw.launched) == 2  # the shared browser was relaunched
        assert len(fake_pw.browsers) == 2

    async def test_close_all_without_launch_is_noop(self, browser, fake_pw):
        await browser.close_all()
        assert fake_pw.start_calls == 0
        assert fake_pw.stop_calls == 0

    async def test_close_all_swallows_stop_errors(self, browser, fake_pw):
        await browser.open(1, "account_001")

        async def bad_stop():
            raise RuntimeError("stop failed")

        fake_pw.stop = bad_stop
        await browser.close_all()
        assert browser.active() == []

    async def test_sweep_inactive_closes_only_stale_contexts(self, browser, fake_pw, state_store):
        timeout = browser.settings.session_inactivity_timeout_min
        stale = await browser.open(1, "account_001")
        fresh = await browser.open(2, "account_002")
        stale.last_used = time.time() - timeout * 60 - 5
        closed = await browser.sweep_inactive()
        assert closed == [1]
        assert stale.context.closed is True
        assert stale.context.storage_state_calls == [True]  # state saved before the idle context closed
        assert state_store.exists("account_001") and not state_store.exists("account_002")
        assert browser.get(1) is None
        assert fresh.context.closed is False
        assert browser.get(2) is fresh
        assert [c.account_id for c in browser.active()] == [2]

    async def test_sweep_keeps_a_context_open_when_its_state_cannot_be_saved(self, browser, state_store):
        timeout = browser.settings.session_inactivity_timeout_min
        stale = await browser.open(1, "account_001")
        fresh = await browser.open(2, "account_002")
        stale.last_used = time.time() - timeout * 60 - 5
        stale.context.storage_state_error = RuntimeError("Page crashed")
        with pytest.raises(BrowserError, match="could not save the rest"):
            await browser.sweep_inactive()
        assert stale.context.closed is False
        assert browser.get(1) is stale
        assert state_store.exists("account_001") is False
        assert fresh.context.closed is False

    async def test_sweep_boundary_keeps_contexts_exactly_at_cutoff(self, browser):
        ctx = await browser.open(1, "account_001")
        timeout = browser.settings.session_inactivity_timeout_min
        ctx.last_used = time.time() - timeout * 60 + 30  # just inside the window
        assert await browser.sweep_inactive() == []
        assert browser.get(1) is ctx

    async def test_sweep_with_nothing_open(self, browser):
        assert await browser.sweep_inactive() == []

    async def test_sweep_uses_current_settings_timeout(self, browser, fake_pw):
        await browser.open(1, "account_001")
        browser.update_settings(make_settings(session_inactivity_timeout_min=1))
        ctx = browser.get(1)
        ctx.last_used = time.time() - 61
        assert await browser.sweep_inactive() == [1]

    async def test_context_self_close_callback_removes_from_active(self, browser):
        ctx = await browser.open(1, "account_001")
        await ctx.context.close()  # e.g. user closes the browser window
        assert browser.get(1) is None
        assert browser.active() == []


# --------------------------------------------------------------------------- goto_login / classify / fill


class TestGotoLogin:
    async def test_goto_login_navigates_to_the_mailbox_entry(self, browser, fake_pw):
        # Open lands on the mailbox; the site routes it to the sign-in form when there is no session.
        ctx = await browser.open(1, "account_001")
        await browser.goto_login(ctx)
        assert ctx.page.goto_calls == [MAILBOX_ENTRY_URL]
        assert ctx.page.url == SIGNIN_URL

    async def test_goto_login_with_valid_session_lands_on_mailbox_without_filling(self, browser, fake_pw, state_store):
        b = BrowserService(state_store, make_settings(browser_headless=True), playwright_factory=fake_pw)
        b.settle_timeout_s = 0.1
        fake_pw.use_logged_in_inbox()
        fake_pw.default_page_hook = lambda page: setattr(page, "settle_polls", 2)
        ctx = await b.open(1, "account_001")
        page = await b.goto_login(ctx)
        assert page is ctx.page
        assert page.url == MAILBOX_URL
        assert page.goto_calls == [MAILBOX_ENTRY_URL]
        assert page.filled == [] and page.clicks == []

    async def test_goto_login_waits_while_the_site_is_routing(self, browser, fake_pw, state_store):
        b = BrowserService(state_store, make_settings(browser_headless=True), playwright_factory=fake_pw)
        b.settle_timeout_s = 5
        fake_pw.use_logged_in_inbox()
        fake_pw.default_page_hook = lambda page: setattr(page, "settle_polls", 3)
        ctx = await b.open(1, "account_001")
        await b.goto_login(ctx)
        assert ctx.page.url == MAILBOX_URL  # left the /app/mailbox/loading route before returning
        assert await b.classify(ctx) == "logged_in"

    async def test_goto_login_gives_up_when_the_site_never_finishes_routing(self, browser, fake_pw, state_store):
        b = BrowserService(state_store, make_settings(browser_headless=True), playwright_factory=fake_pw)
        b.settle_timeout_s = 0.05
        fake_pw.has_password = False
        fake_pw.default_page_hook = lambda page: setattr(page, "settle_polls", 1000)
        ctx = await b.open(1, "account_001")
        page = await b.goto_login(ctx)
        assert page.url == MAILBOX_LOADING_URL
        assert await b.classify(ctx) == "auth_required"  # still loading is not "logged in"

    async def test_mailbox_entry_and_signin_urls(self, state_store, fake_pw):
        b = BrowserService(state_store, make_settings(login_url="https://atomicmail.io/"), playwright_factory=fake_pw)
        assert b.mailbox_url() == MAILBOX_ENTRY_URL and b.entry_url() == MAILBOX_ENTRY_URL
        assert b.signin_url() == SIGNIN_URL
        other = BrowserService(state_store, make_settings(login_url="https://example.com/login"), playwright_factory=fake_pw)
        assert other.mailbox_url() == "" and other.entry_url() == "https://example.com/login"

    async def test_goto_login_with_password_field_stays(self, browser):
        ctx = await browser.open(1, "account_001")
        page = await browser.goto_login(ctx)
        assert page is ctx.page
        assert page.filled == []

    @pytest.fixture
    def other_site(self, state_store, fake_pw):
        """A non-Atomic-Mail configured URL still uses the generic landing-page path."""
        b = BrowserService(state_store, make_settings(login_url="https://example.com/", browser_headless=True), playwright_factory=fake_pw)
        b.settle_timeout_s = 0.05
        return b

    async def test_goto_login_follows_login_link_popup(self, other_site, fake_pw):
        fake_pw.has_password = False
        fake_pw.page_url = "https://example.com/"
        ctx = await other_site.open(1, "account_001")
        popup = ctx.context.make_page("about:blank", has_password=True)
        popup.landing_url = "https://example.com/login"
        ctx.context.popup_page_factory = lambda: popup
        result = await other_site.goto_login(ctx)
        assert result is popup
        assert ctx.page is popup
        assert popup in ctx.context.pages

    async def test_goto_login_click_that_redirects_same_tab(self, other_site, fake_pw):
        fake_pw.has_password = False
        fake_pw.page_url = "https://example.com/"
        ctx = await other_site.open(1, "account_001")
        page = ctx.page

        def click(page_obj):
            page_obj.url = "https://example.com/login"
            page_obj.has_password = True

        page.on_login_link_click = click
        result = await other_site.goto_login(ctx)
        assert result is page  # no popup -> the same page is re-used and still holds the login form
        assert page.has_password is True

    async def test_goto_login_without_login_link_returns_current_page(self, other_site, fake_pw):
        fake_pw.has_password = False
        fake_pw.page_url = "https://example.com/"
        ctx = await other_site.open(1, "account_001")
        ctx.page.show_login_link = False
        result = await other_site.goto_login(ctx)
        assert result is ctx.page

    async def test_goto_login_failure_raises_browser_error(self, browser):
        ctx = await browser.open(1, "account_001")
        ctx.page.goto_error = RuntimeError("net::ERR_NAME_NOT_RESOLVED\nstack...")
        with pytest.raises(BrowserError, match="Could not open"):
            await browser.goto_login(ctx)
        with pytest.raises(BrowserError, match="ERR_NAME_NOT_RESOLVED"):
            await browser.goto_login(ctx)


class TestClassify:
    async def test_classify_reads_current_page(self, browser, fake_pw):
        ctx = await browser.open(1, "account_001")
        assert await browser.classify(ctx) == "auth_required"
        ctx.page.url = "https://atomicmail.io/inbox"
        ctx.page.has_password = False
        assert await browser.classify(ctx) == "logged_in"
        ctx.page.url = "https://atomicmail.io/login"
        ctx.page.has_password = True
        assert await browser.classify(ctx) == "auth_required"

    @pytest.mark.parametrize(
        ("url", "expected"),
        [
            ("https://atomicmail.io/app/auth/sign-in", True),
            ("https://www.atomicmail.io/app/auth/sign-in", True),
            ("https://ATOMICMAIL.IO/app/auth/sign-in", True),
            ("http://atomicmail.io/app/auth/sign-in", False),
            ("https://atomicmail.io:8443/app/auth/sign-in", False),
            ("https://atomicmail.io.evil.com/app/auth/sign-in", False),
            ("https://evil.com/?next=https://atomicmail.io/app/auth/sign-in", False),
            ("https://login.atomicmail.io/", False),
            ("about:blank", False),
            ("", False),
        ],
    )
    def test_approved_credential_origin(self, url, expected):
        assert approved_credential_origin(url) is expected


# --------------------------------------------------------------------------- auto sign in (two-step form)


class TestAutoLogin:
    @pytest.fixture
    def fast_browser(self, state_store, fake_pw):
        b = BrowserService(state_store, make_settings(browser_headless=True), playwright_factory=fake_pw)
        b.step_timeout_ms = 60
        b.inbox_timeout_s = 0.05
        b.nav_timeout_ms = 1000
        b.submit_pause_ms = 1
        b.settle_timeout_s = 0.05
        return b

    async def _open_atomic(self, fast_browser, fake_pw, **flags):
        def hook(page):
            page.atomic = True
            for k, v in flags.items():
                setattr(page, k, v)

        fake_pw.default_page_hook = hook
        ctx = await fast_browser.open(1, "account_001")
        return ctx

    async def test_happy_path_types_email_then_password_and_opens_inbox(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw)
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "logged_in"
        assert result["url"] == INBOX_URL
        # The mailbox entry is loaded and the site routes it to the sign-in page for typing.
        assert ctx.page.goto_calls == [MAILBOX_ENTRY_URL]
        page = ctx.page
        assert page.clicks[:4] == ["username", "submit", "password", "signin"]
        # Typed through the real selectors, in order: username (cleared then typed), then password.
        assert page.filled[0] == ('input[name="username"]', "")
        assert page.filled[1] == ('input[name="username"]', "alice@atomicmail.io")
        assert page.filled[2] == ('input[data-testid="login-password-input"]', "")
        assert page.filled[3] == ('input[data-testid="login-password-input"]', "s3cret-pw")
        assert page.atomic_step == 2

    async def test_closes_promo_popup_after_inbox_loads(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw, popup_close_visible=True)
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "logged_in"
        assert "close-popup" in ctx.page.clicks

    async def test_a_close_button_on_its_own_is_not_an_open_mailbox(self, fast_browser, fake_pw):
        # The sign-in page is still showing (no settled mailbox URL): a "Close" button must not count as logged in.
        ctx = await self._open_atomic(fast_browser, fake_pw, popup_close_visible=True, inbox_url="")
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "submitted"
        assert "did not load" in result["message"]

    async def test_blank_page_after_navigation_is_loaded_once_more(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw)
        page = ctx.page
        real_goto = page.goto
        calls = []

        async def goto(url, wait_until=None, **kwargs):
            calls.append(url)
            if len(calls) == 1:
                page.url = "about:blank"  # the first load left the tab blank
                return
            await real_goto(url, wait_until=wait_until, **kwargs)

        page.goto = goto
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "logged_in"
        assert calls == [MAILBOX_ENTRY_URL, MAILBOX_ENTRY_URL]

    async def test_already_signed_in_does_not_type(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw, atomic_step=3)
        ctx.page.url = INBOX_URL
        ctx.page.goto = _noop_goto(INBOX_URL, ctx.page)
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "logged_in"
        assert "Already signed in" in result["message"]
        assert ctx.page.filled == []
        assert ctx.page.clicks == []

    async def test_valid_session_routes_the_mailbox_entry_to_the_mailbox(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(
            fast_browser, fake_pw, logged_in_url=MAILBOX_URL, has_password=False, login_url=SIGNIN_URL, settle_polls=2
        )
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "logged_in"
        assert "Already signed in" in result["message"]
        assert result["url"] == MAILBOX_URL
        assert ctx.page.goto_calls == [MAILBOX_ENTRY_URL]
        assert ctx.page.clicks == []
        assert ctx.page.filled == []

    async def test_stuck_loading_route_is_not_logged_in(self, fast_browser, fake_pw):
        fast_browser.settle_timeout_s = -1  # no grace for the stuck loading route
        ctx = await self._open_atomic(
            fast_browser, fake_pw, logged_in_url=MAILBOX_URL, has_password=False, login_url=SIGNIN_URL, settle_polls=1000
        )
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "manual"
        assert result["url"] == MAILBOX_LOADING_URL
        assert ctx.page.filled == []

    async def test_missing_username_field_pauses_for_manual(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw, atomic_username=False)
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "manual"
        assert "No sign-in form" in result["message"]
        assert "s3cret-pw" not in result["message"]
        assert ctx.page.filled == []
        assert ctx.page.clicks == []

    async def test_password_step_never_appearing_pauses_for_manual(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw, atomic_step_stuck=True)
        ctx.page.clicked = lambda name: ctx.page.clicks.append(name)  # submit click does not advance
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "manual"
        assert "password step did not appear" in result["message"]
        assert "s3cret-pw" not in result["message"]
        # Email was typed, password was never typed.
        assert all(v != "s3cret-pw" for _, v in ctx.page.filled)
        assert ctx.page.clicks == ["username", "submit"]

    async def test_non_atomicmail_host_pauses_for_manual(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw)
        ctx.page.goto = _noop_goto("https://example.com/signin", ctx.page)
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "manual"
        assert "Finish the sign-in in the browser window" in result["message"]
        assert ctx.page.filled == []

    @pytest.mark.parametrize(
        "url",
        [
            "http://atomicmail.io/app/auth/sign-in",
            "https://atomicmail.io:8443/app/auth/sign-in",
            "https://atomicmail.io.evil.com/app/auth/sign-in",
        ],
    )
    async def test_auto_login_never_types_on_an_unapproved_origin(self, fast_browser, fake_pw, url):
        ctx = await self._open_atomic(fast_browser, fake_pw)
        ctx.page.goto = _noop_goto(url, ctx.page)
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "manual"
        assert "Finish the sign-in in the browser window" in result["message"]
        assert ctx.page.filled == [] and ctx.page.clicks == []

    async def test_origin_change_before_the_password_step_blocks_typing(self, fast_browser, fake_pw):
        def hook(page):
            page.atomic = True
            original = page.clicked

            def clicked(name):
                original(name)
                if name == "submit":
                    page.url = "https://atomicmail.io.evil.com/app/auth/sign-in"

            page.clicked = clicked

        fake_pw.default_page_hook = hook
        ctx = await fast_browser.open(1, "account_001")
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "manual"
        assert "left the HTTPS Atomic Mail sign-in origin" in result["message"]
        assert "s3cret-pw" not in result["message"]
        assert all(v != "s3cret-pw" for _, v in ctx.page.filled)

    async def test_inbox_not_detected_in_time_is_reported_unconfirmed(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw, inbox_url="")
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "submitted"
        assert "did not load" in result["message"]
        assert "s3cret-pw" not in result["message"]
        assert ctx.page.clicks[:4] == ["username", "submit", "password", "signin"]

    async def test_loading_route_after_sign_in_click_is_not_counted_as_an_open_mailbox(self, fast_browser, fake_pw):
        # Sign-in lands on the transient /app/mailbox/loading route and never settles: that is "submitted", not "logged_in".
        ctx = await self._open_atomic(fast_browser, fake_pw, inbox_url=MAILBOX_LOADING_URL)
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "submitted"
        assert result["url"] == MAILBOX_LOADING_URL

    async def test_sign_in_error_is_reported_as_rejected_without_waiting_for_timeout(self, fast_browser, fake_pw):
        import time

        fast_browser.inbox_timeout_s = 30.0  # would hang the test if the error message were ignored
        ctx = await self._open_atomic(fast_browser, fake_pw, show_login_error=True, inbox_url="")
        started = time.monotonic()
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert time.monotonic() - started < 1.0
        assert result["outcome"] == "rejected"
        assert "Incorrect password or username" in result["message"]
        assert "s3cret-pw" not in result["message"]
        assert ctx.page.clicks[:4] == ["username", "submit", "password", "signin"]

    async def test_error_text_is_whitespace_collapsed_and_capped(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw, show_login_error=True, inbox_url="")
        ctx.page.error_text = "  Too many\n attempts   " + "x" * 300
        result = await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "rejected"
        assert result["message"].startswith("The site rejected the sign-in: Too many attempts ")
        assert len(result["message"]) < 230

    async def test_navigation_failure_raises_browser_error(self, fast_browser, fake_pw):
        ctx = await self._open_atomic(fast_browser, fake_pw)
        ctx.page.goto_error = RuntimeError("ERR_CONNECTION_REFUSED")
        with pytest.raises(BrowserError) as info:
            await fast_browser.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert MAILBOX_ENTRY_URL in str(info.value)
        assert "s3cret-pw" not in str(info.value)

    @pytest.mark.parametrize("configured", [SIGNIN_URL, "https://atomicmail.io/", MAILBOX_ENTRY_URL])
    async def test_atomicmail_configured_urls_still_open_through_the_mailbox_entry(self, state_store, fake_pw, configured):
        # The site does not route /app/auth/sign-in by session state, so Open always starts at the mailbox.
        b = BrowserService(state_store, make_settings(login_url=configured), playwright_factory=fake_pw)
        b.step_timeout_ms = 60
        b.inbox_timeout_s = 0.05
        b.submit_pause_ms = 1
        b.settle_timeout_s = 0.05
        ctx = await self._open_atomic(b, fake_pw)
        result = await b.auto_login(ctx, "alice@atomicmail.io", "s3cret-pw")
        assert result["outcome"] == "logged_in"
        assert ctx.page.goto_calls == [MAILBOX_ENTRY_URL]

    async def test_other_configured_url_is_used_as_is(self, state_store, fake_pw):
        b = BrowserService(state_store, make_settings(login_url="https://example.com/login"), playwright_factory=fake_pw)
        b.settle_timeout_s = 0.05
        ctx = await b.open(1, "account_001")
        await b.goto_login(ctx)
        assert ctx.page.goto_calls == ["https://example.com/login"]


async def _coro(value):
    return value


def test_delete_state_file_only_removes_that_account(tmp_path):
    states = tmp_path / "states"
    states.mkdir()
    one = state_path(states, "account_001")
    two = state_path(states, "account_002")
    one.write_bytes(b"one")
    two.write_bytes(b"two")
    assert delete_state_file(states, "account_001") is True
    assert not one.exists()
    assert two.exists()
    assert delete_state_file(states, "account_001") is False
    assert delete_state_file(states, "../account_002") is False
    assert two.exists()
    assert delete_state_file(states, "not-a-profile") is False


def _noop_goto(url: str, page):
    async def goto(_target, **kwargs):
        page.goto_calls.append(_target)
        page.url = url

    return goto
