"""Shared fixtures and fakes for the AMM test-suite. No network, no real browsers, no real keyring."""

from __future__ import annotations

import asyncio
import copy
import re
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.config import Settings
from app.db import init_db, make_engine, make_session_factory
from app.models import Account
from app.repositories import AccountFilter
from app.runtime import build_state
from app.services import account_service

LOGIN_URL = "https://atomicmail.io/"
# What "Open" navigates to (live-checked): the site routes it to the mailbox or to the sign-in form.
MAILBOX_ENTRY_URL = "https://atomicmail.io/app/mailbox/"
MAILBOX_LOADING_URL = "https://atomicmail.io/app/mailbox/loading"
MAILBOX_URL = "https://atomicmail.io/app/mailbox/6b2d70e5230843441fccfe13"
SIGNIN_URL = "https://atomicmail.io/app/auth/sign-in"
TEST_PASSWORD = "Sup3r-Secret-Pa55!"
PASSWORD_SELECTOR = "input[type='password']:visible"
EMAIL_SELECTOR = "input[type='email']:visible"
ATOMIC_USERNAME = 'input[name="username"]'
ATOMIC_SUBMIT = 'button[data-testid="login-submit"]'
ATOMIC_PASSWORD = 'input[data-testid="login-password-input"]'
ATOMIC_SIGNIN = 'button[data-testid="login-signin-button"]'
ATOMIC_POPUP_CLOSE = 'button[title="Close"]'
ATOMIC_ERROR = '[data-testid="login-error-message"]'
ATOMIC_SELECTORS = {
    ATOMIC_USERNAME: "username",
    ATOMIC_SUBMIT: "submit",
    ATOMIC_PASSWORD: "password",
    ATOMIC_SIGNIN: "signin",
    ATOMIC_POPUP_CLOSE: "close-popup",
}


# --------------------------------------------------------------------------- credential store / state fixtures


class MemoryKeyring:
    """In-memory credential backend injected through create_app(credential_backend=...); the app's default store is the encrypted LocalVault."""

    def __init__(self) -> None:
        self.store: dict[tuple[str, str], str] = {}
        self.calls: list[tuple] = []

    def set_password(self, service: str, username: str, password: str) -> None:
        self.calls.append(("set", service, username))
        self.store[(service, username)] = password

    def get_password(self, service: str, username: str) -> str | None:
        self.calls.append(("get", service, username))
        return self.store.get((service, username))

    def delete_password(self, service: str, username: str) -> None:
        self.calls.append(("delete", service, username))
        if (service, username) not in self.store:
            raise KeyError("not found")
        del self.store[(service, username)]


def make_settings(**overrides) -> Settings:
    base = dict(
        login_url=LOGIN_URL,
        lock_timeout_min=0,  # auto-lock disabled unless a test asks for it
        browser_headless=True,
        backup_dir="",
    )
    base.update(overrides)
    return Settings(**base)


def account_form(
    email: str,
    *,
    display_name: str = "",
    description: str = "",
    notes: str = "",
    group_id: str | int = "",
    new_group: str = "",
    favorite: bool = False,
    enabled: bool = True,
) -> SimpleNamespace:
    return SimpleNamespace(
        email=email,
        display_name=display_name,
        description=description,
        notes=notes,
        group_id=str(group_id) if group_id != "" else "",
        new_group=new_group,
        favorite=favorite,
        enabled=enabled,
    )


def add_account(state, email: str, **kwargs) -> Account:
    """Create an account through the service and commit."""
    with state.sessions() as db:
        account = account_service.create_account(db, account_form(email, **kwargs))
        db.commit()
        return account


def save_password(state, account: Account, password: str = TEST_PASSWORD) -> str:
    with state.sessions() as db:
        acct = account_service.get_account(db, account.id)
        account_service.save_credential(db, acct, password, state.credentials)
        db.commit()
        return acct.credential_ref


def set_account_status(state, account_id: int, status, detail: str = "") -> None:
    with state.sessions() as db:
        acct = account_service.get_account(db, account_id)
        acct.status = status.value if hasattr(status, "value") else str(status)
        acct.status_detail = detail
        db.commit()


def get_account_row(state, account_id: int) -> Account | None:
    with state.sessions() as db:
        acct = db.get(Account, account_id)
        if acct is None:
            return None
        db.expunge(acct)
        return acct


def bulk_insert_accounts(state, count: int, *, start: int = 1, prefix: str = "user") -> None:
    """Fast fixture path for large datasets: one transaction, many rows, unique profile_seq/profile_id."""
    now = datetime.now(UTC)
    rows = [
        {
            "email": f"{prefix}{n:04d}@atomicmail.io",
            "display_name": "",
            "description": "",
            "notes": "",
            "favorite": False,
            "enabled": True,
            "status": "saved",
            "status_detail": "",
            "profile_seq": n,
            "profile_id": f"account_{n:03d}",
            "created_at": now,
            "updated_at": now,
        }
        for n in range(start, start + count)
    ]
    with state.sessions() as db:
        db.execute(Account.__table__.insert(), rows)
        db.commit()


def get_accounts(state, **filter_kwargs) -> tuple[list[Account], int]:
    with state.sessions() as db:
        accounts, total = account_service.list_accounts(db, AccountFilter(**filter_kwargs))
        return accounts, total


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def memory_keyring() -> MemoryKeyring:
    return MemoryKeyring()


@pytest.fixture
def db(tmp_path):
    """Plain session on a fresh database: no default groups, no browser, no credentials."""
    engine = make_engine(tmp_path / "unit.sqlite3")
    init_db(engine)
    session = make_session_factory(engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture
def make_state(tmp_path):
    """Factory: real AppState on tmp_path with a MemoryKeyring backend and optional fake browser."""

    def _make(
        *,
        name: str = "data",
        settings: Settings | None = None,
        keyring_backend: MemoryKeyring | None = None,
        browser_factory=None,
        data_dir: Path | None = None,
    ):
        directory = data_dir or (tmp_path / name)
        return build_state(
            directory,
            settings or make_settings(),
            browser_factory=browser_factory,
            credential_backend=keyring_backend if keyring_backend is not None else MemoryKeyring(),
        )

    return _make


@pytest.fixture
def state(make_state):
    return make_state()


# --------------------------------------------------------------------------- browser fakes


class FakeLocator:
    """Matches the locator surface used by BrowserService; visibility comes from FakePage flags."""

    def __init__(self, page: FakePage, selector: str, *, text_filter: str | None = None):
        self._page = page
        self.selector = selector
        self._text_filter = text_filter

    @property
    def first(self) -> FakeLocator:
        return self

    def filter(self, has_text=None, **kwargs) -> FakeLocator:
        pattern = has_text.pattern if hasattr(has_text, "pattern") else str(has_text or "")
        return FakeLocator(self._page, self.selector, text_filter=pattern)

    def _visible(self) -> bool:
        return self._page.selector_matches(self.selector, self._text_filter)

    async def count(self) -> int:
        return 1 if self._visible() else 0

    async def is_visible(self) -> bool:
        return self._visible()

    async def fill(self, value: str) -> None:
        if not self._visible():
            raise RuntimeError(f"Element not visible: {self.selector}")
        self._page.filled.append((self.selector, value))

    async def type(self, value: str, delay: float | None = None) -> None:
        if not self._visible():
            raise RuntimeError(f"Element not visible: {self.selector}")
        self._page.filled.append((self.selector, value))

    async def press_sequentially(self, value: str, delay: float | None = None) -> None:
        await self.type(value, delay=delay)

    async def wait_for(self, state: str = "visible", timeout: int | None = None, **kwargs) -> None:
        if not self._visible():
            raise TimeoutError(f"Timed out waiting for {self.selector} state={state} timeout={timeout}")

    async def inner_text(self) -> str:
        if not self._visible():
            raise RuntimeError(f"Element not visible: {self.selector}")
        return self._page.error_text

    async def click(self) -> None:
        if not self._visible():
            raise RuntimeError(f"Element not visible: {self.selector}")
        self._page.clicked(ATOMIC_SELECTORS.get(self.selector, self.selector))
        if self._page.on_login_link_click is not None:
            self._page.on_login_link_click(self._page)


class FakePage:
    def __init__(
        self,
        url: str = "about:blank",
        *,
        has_password: bool = True,
        email_field: bool = True,
        logged_in_url: str | None = None,
        login_url: str = LOGIN_URL,
    ):
        self.url = url
        self.has_password = has_password
        self.email_field = email_field
        # Where the site redirects a valid session that visits the login URL (the real site lands in /inbox).
        self.logged_in_url = logged_in_url
        self.login_url = login_url
        self.login_link_text = "Log in"
        self.filled: list[tuple[str, str]] = []
        self.goto_calls: list[str] = []
        self.bring_to_front_calls = 0
        self.goto_error: Exception | None = None
        self.show_login_link = True
        self.on_login_link_click = None
        self.landing_url: str | None = None  # if set, adopted as the URL when opened as a popup
        # Atomic Mail two-step sign-in fakes: when atomic_step is 1 only the username field is visible,
        # after the submit click it becomes 2 and the password field shows, after sign-in the URL lands on inbox_url.
        self.atomic = False
        self.atomic_step = 0
        self.atomic_username = True
        self.inbox_url = "https://atomicmail.io/app/inbox"
        self.popup_close_visible = False
        self.show_login_error = False  # the site's "Incorrect password or username" message is visible
        self.error_text = "Incorrect password or username"
        self.clicks: list[str] = []
        # Site routing of the mailbox entry: with settle_polls > 0 it first shows the loading route, then the
        # redirect target (logged_in_url when a session exists, else the sign-in page). No form shows while loading.
        self.settle_polls = 0
        self._pending_target: str | None = None
        self.closed = False  # set when the page/window was closed

    def is_closed(self) -> bool:  # matches Playwright's synchronous Page.is_closed()
        return self.closed

    def clicked(self, name: str) -> None:
        self.clicks.append(name)
        if not self.atomic:
            return
        if name == "submit" and self.atomic_step == 1:
            self.atomic_step = 2
        elif name == "signin" and self.atomic_step == 2 and self.inbox_url:
            self.url = self.inbox_url

    def selector_matches(self, selector: str, text_filter: str | None) -> bool:
        if self._pending_target is not None and selector not in ("a, button", "a", "button", ATOMIC_POPUP_CLOSE):
            return False  # the loading route has no form yet
        if selector == PASSWORD_SELECTOR:
            return self.has_password and not (self.atomic and self.atomic_step != 2)
        if selector == EMAIL_SELECTOR:
            return self.email_field
        if selector == ATOMIC_USERNAME:
            return self.atomic and self.atomic_step in (0, 1) and self.atomic_username
        if selector == ATOMIC_SUBMIT:
            return self.atomic and self.atomic_step == 1
        if selector == ATOMIC_PASSWORD:
            return self.atomic and self.atomic_step == 2
        if selector == ATOMIC_SIGNIN:
            return self.atomic and self.atomic_step == 2
        if selector == ATOMIC_POPUP_CLOSE:
            return self.atomic and self.popup_close_visible
        if selector == ATOMIC_ERROR:
            return self.atomic and self.show_login_error
        if selector in ("a, button", "a", "button"):
            if not self.show_login_link:
                return False
            if text_filter is None:
                return True
            return re.search(text_filter, self.login_link_text, re.IGNORECASE) is not None
        return False

    def locator(self, selector: str, **kwargs) -> FakeLocator:
        return FakeLocator(self, selector)

    async def goto(self, url: str, wait_until: str | None = None, **kwargs) -> None:
        self.goto_calls.append(url)
        if self.goto_error is not None:
            raise self.goto_error
        self.url = url
        if url.rstrip("/") == MAILBOX_ENTRY_URL.rstrip("/"):
            # The live site routes the mailbox entry: to the mailbox with a valid session, else to the sign-in page.
            target = self.logged_in_url or SIGNIN_URL
            if not self.has_password and target != SIGNIN_URL:
                self.atomic_step = 3  # a logged-in profile has no sign-in step
            if self.settle_polls > 0:
                self._pending_target = target
                self.url = MAILBOX_LOADING_URL
                return
            self.url = target
        elif self.logged_in_url and not self.has_password and url.rstrip("/") == self.login_url.rstrip("/"):
            self.url = self.logged_in_url
        if self.atomic:
            self.atomic_step = 1 if self.atomic_username else 0

    async def bring_to_front(self) -> None:
        self.bring_to_front_calls += 1

    async def wait_for_load_state(self, state: str = "load", timeout: int | None = None, **kwargs) -> None:
        return None

    async def wait_for_timeout(self, ms: float) -> None:
        if self._pending_target is None:
            return
        await asyncio.sleep(0.001)  # routing is time-based, like the live site's ~4 s client-side redirect
        self.settle_polls -= 1
        if self.settle_polls <= 0:
            self.url, self._pending_target = self._pending_target, None
            if self.atomic:
                self.atomic_step = 1 if self.atomic_username else 0


class _ExpectPage:
    def __init__(self, context: FakeContext, timeout: int | None = None):
        self._context = context
        self.timeout = timeout
        self.value: FakePage | None = None

    async def __aenter__(self) -> _ExpectPage:
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            return False
        popup = self._context.popup_page_factory() if self._context.popup_page_factory else None
        if popup is None:
            raise TimeoutError(f"no popup page opened within {self.timeout}ms")
        if popup.landing_url:
            popup.url = popup.landing_url
        self._context.pages.append(popup)
        self.value = popup
        return False


class FakeContext:
    """Matches the slice of Playwright's non-persistent BrowserContext used by BrowserService."""

    def __init__(
        self,
        *,
        url: str = "about:blank",
        has_password: bool = True,
        logged_in_url: str | None = None,
        login_url: str = LOGIN_URL,
        restore_state: dict | None = None,
    ):
        self.logged_in_url = logged_in_url
        self.login_url = login_url
        self.restore_state = restore_state  # the storage_state passed to new_context(), if any
        self.saved_storage: dict = (
            {"cookies": [], "origins": []} if restore_state is None else copy.deepcopy(restore_state)
        )
        self.storage_state_calls: list = []  # values of indexed_db= passed to storage_state()
        self.storage_state_error: Exception | None = None
        self.page_hook = None
        self.pages: list[FakePage] = [self.make_page(url, has_password=has_password)]
        self.closed = False
        self.close_calls = 0
        self.close_callbacks: list = []
        self.timeout_ms: int | None = None
        self.popup_page_factory = None
        self.clear_cookies_calls = 0

    def make_page(self, url: str = "about:blank", *, has_password: bool = True, email_field: bool = True) -> FakePage:
        page = FakePage(
            url,
            has_password=has_password,
            email_field=email_field,
            logged_in_url=self.logged_in_url,
            login_url=self.login_url,
        )
        if self.page_hook is not None:
            self.page_hook(page)
        return page

    @property
    def page(self) -> FakePage:
        return self.pages[0]

    async def new_page(self) -> FakePage:
        page = self.make_page("about:blank", has_password=False)
        self.pages.append(page)
        return page

    def on(self, event: str, callback) -> None:
        if event == "close":
            self.close_callbacks.append(callback)

    def set_default_timeout(self, ms: int) -> None:
        self.timeout_ms = ms

    async def close(self) -> None:
        self.closed = True
        self.close_calls += 1
        for page in self.pages:
            page.closed = True
        for cb in list(self.close_callbacks):
            cb()

    async def clear_cookies(self) -> None:
        self.clear_cookies_calls += 1

    def expect_page(self, timeout: int | None = None) -> _ExpectPage:
        return _ExpectPage(self, timeout)

    async def storage_state(self, *, indexed_db: bool | None = None, **kwargs) -> dict:
        self.storage_state_calls.append(indexed_db)
        if self.storage_state_error is not None:
            raise self.storage_state_error
        return copy.deepcopy(self.saved_storage)


class FakeBrowser:
    """One shared Chromium process: launches isolated contexts via new_context()."""

    def __init__(self, playwright: FakePlaywright, options: dict):
        self._pw = playwright
        self.options = options
        self.closed = False
        self.close_calls = 0
        self.connected = True
        self.new_context_calls: list[dict] = []
        self.disconnect_callbacks: list = []

    def is_connected(self) -> bool:
        return self.connected and not self.closed

    def on(self, event: str, callback) -> None:
        if event == "disconnected":
            self.disconnect_callbacks.append(callback)

    async def new_context(self, **options) -> FakeContext:
        if not self.is_connected():
            raise RuntimeError("Target page, context or browser has been closed")
        self.new_context_calls.append(options)
        restore_state = options.get("storage_state")
        if self._pw.context_factory is not None:
            context = self._pw.context_factory(**options)
            context.restore_state = restore_state
        else:
            context = self._pw.make_default_context(**options)
        self._pw.contexts.append(context)
        return context

    async def close(self) -> None:
        self.closed = True
        self.close_calls += 1
        self.connected = False
        for cb in list(self.disconnect_callbacks):
            cb()

    def crash(self) -> None:
        """Simulate the shared browser process dying unexpectedly."""
        self.connected = False
        for cb in list(self.disconnect_callbacks):
            cb()


class FakeBrowserType:
    def __init__(self, playwright: FakePlaywright):
        self._pw = playwright

    async def launch(self, **options) -> FakeBrowser:
        self._pw.launched.append(options)
        if self._pw.launch_error is not None:
            raise self._pw.launch_error
        browser = FakeBrowser(self._pw, options)
        self._pw.browsers.append(browser)
        return browser


class FakePlaywright:
    """Async-callable factory used as `browser_factory`; also exposes knobs for the fake page state."""

    def __init__(self) -> None:
        self.launched: list[dict] = []  # options passed to chromium.launch()
        self.browsers: list[FakeBrowser] = []
        self.contexts: list[FakeContext] = []
        self.launch_error: Exception | None = None
        self.context_factory = None
        # Default page state for newly created contexts; tests flip these before opening a session.
        self.page_url = "about:blank"
        self.has_password = True
        self.logged_in_url: str | None = None
        self.login_url = LOGIN_URL
        self.default_page_hook = None  # optional callable(page) applied to every page the fake creates
        self.chromium = FakeBrowserType(self)
        self.start_calls = 0
        self.stop_calls = 0
        self.stopped = False

    async def __call__(self):
        self.start_calls += 1
        return self

    async def stop(self) -> None:
        self.stop_calls += 1
        self.stopped = True

    def make_default_context(self, **options) -> FakeContext:
        context = FakeContext(
            url=self.page_url,
            has_password=self.has_password,
            logged_in_url=self.logged_in_url,
            login_url=self.login_url,
            restore_state=options.get("storage_state"),
        )
        context.page_hook = self.default_page_hook
        for page in context.pages:
            if self.default_page_hook is not None:
                self.default_page_hook(page)
        return context

    @property
    def browser(self) -> FakeBrowser:
        assert self.browsers, "no browser was launched"
        return self.browsers[-1]

    @property
    def last_context(self) -> FakeContext:
        assert self.contexts, "no browser context was launched"
        return self.contexts[-1]

    def use_logged_in_inbox(self) -> None:
        """Simulate a profile whose saved session is valid: the mailbox entry routes to /app/mailbox/<id>, no form."""
        self.page_url = MAILBOX_URL
        self.has_password = False
        self.logged_in_url = MAILBOX_URL
        self.login_url = SIGNIN_URL


@pytest.fixture
def fake_pw():
    return FakePlaywright()


@pytest.fixture
def fake_pw_factory(fake_pw):
    return fake_pw


# --------------------------------------------------------------------------- web client helpers


def parse_csrf_meta(html: str) -> str | None:
    match = re.search(r'<meta[^>]+name=["\']csrf-token["\'][^>]+content=["\']([^"\']+)["\']', html)
    if match is None:
        match = re.search(r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']csrf-token["\']', html)
    return match.group(1) if match else None


def parse_hidden_token(html: str) -> str:
    match = re.search(r'<input[^>]+name=["\']token["\'][^>]+value=["\']([^"\']+)["\']', html)
    if match is None:
        match = re.search(r'<input[^>]+value=["\']([^"\']+)["\'][^>]+name=["\']token["\']', html)
    assert match, "no hidden token input in import preview HTML"
    return match.group(1)


def csrf_token(client) -> str:
    token = client.cookies.get("amm_csrf")
    if token:
        return token
    resp = client.get("/")
    token = client.cookies.get("amm_csrf") or parse_csrf_meta(resp.text)
    assert token, "no CSRF cookie/token issued by GET /"
    return token


def csrf_post(
    client,
    url: str,
    data=None,
    *,
    files=None,
    headers=None,
    json_body=None,
    follow_redirects: bool = False,
    token: str | None = None,
):
    """POST with the double-submit token from the amm_csrf cookie; does not follow redirects by default."""
    tok = token or csrf_token(client)
    if json_body is not None:
        hdrs = {"X-CSRF-Token": tok, **(headers or {})}
        return client.post(url, json=json_body, headers=hdrs, follow_redirects=follow_redirects)
    if isinstance(data, (list, tuple)):
        payload = list(data) + [("csrf_token", tok)]
    else:
        payload = dict(data or {})
        payload.setdefault("csrf_token", tok)
    return client.post(url, data=payload, files=files, headers=headers or {}, follow_redirects=follow_redirects)


def csrf_get(client, url: str, **kwargs):
    """GET that never follows redirects (so lock redirects are visible)."""
    kwargs.setdefault("follow_redirects", False)
    return client.get(url, **kwargs)


def assert_redirects_to(resp, path: str) -> None:
    assert resp.status_code == 303, f"expected 303, got {resp.status_code}: {resp.text[:300]}"
    location = resp.headers["location"]
    assert location.split("?")[0] == path, f"expected redirect to {path}, got {location}"


def assert_error_redirect(resp) -> None:
    assert resp.status_code == 303, f"expected 303 error redirect, got {resp.status_code}: {resp.text[:300]}"
    location = resp.headers["location"]
    assert "level=error" in location, f"expected level=error in redirect, got {location}"


def assert_rejected(resp, *, allow_200: bool = True) -> None:
    """A form action refused: either a 303 redirect carrying level=error, or (web forms) a 200 re-render."""
    if resp.status_code == 200 and allow_200:
        return
    assert_error_redirect(resp)


def location_query(resp) -> str:
    location = resp.headers.get("location", "")
    return location.split("?", 1)[1] if "?" in location else ""


@contextmanager
def open_client(app):
    from starlette.testclient import TestClient

    with TestClient(app) as client:
        yield client


@pytest.fixture
def make_app(tmp_path):
    """Factory: real create_app(data_dir=..., settings=..., browser_factory=..., credential_backend=...)."""

    def _make(
        *,
        name: str = "webdata",
        settings: Settings | None = None,
        keyring_backend: MemoryKeyring | None = None,
        browser_factory=None,
        data_dir: Path | None = None,
        pass_settings: bool = True,
    ):
        from app.main import create_app

        directory = data_dir or (tmp_path / name)
        directory.mkdir(parents=True, exist_ok=True)
        kwargs = dict(
            data_dir=directory,
            browser_factory=browser_factory,
            credential_backend=keyring_backend if keyring_backend is not None else MemoryKeyring(),
        )
        if pass_settings:
            kwargs["settings"] = settings or make_settings()
        return create_app(**kwargs)

    return _make


@pytest.fixture
def make_client(make_app):
    """Factory: `with make_client(...) as client:` yields a TestClient with the lifespan running."""

    @contextmanager
    def _make(**kwargs):
        app = make_app(**kwargs)
        with open_client(app) as client:
            yield client

    return _make


@pytest.fixture
def app_client(make_client):
    with make_client() as client:
        yield client
