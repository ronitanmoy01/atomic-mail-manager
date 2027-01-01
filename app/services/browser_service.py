"""One shared Chromium process with an isolated, non-persistent BrowserContext per active account.

Each account's cookies, localStorage and IndexedDB are restored from (and saved to) an encrypted
per-account state file through BrowserStateStore, so no full Chromium user-data directory is kept.
The two-step Atomic Mail sign-in flow (email, then password) and its selectors were confirmed against
the live sign-in page with Playwright; a wrong password shows [data-testid="login-error-message"]
quickly. Auto login still never bypasses CAPTCHA/MFA and hands back to the user.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..config import Settings
from .browser_state import BrowserStateStore
from .errors import BrowserError

log = logging.getLogger(__name__)

LOGIN_PATH_RE = re.compile(
    r"(login|log-in|signin|sign-in|logout|log-out|signout|sign-out|/auth|/account/login)", re.IGNORECASE
)
LOGIN_LINK_RE = re.compile(r"\b(log\s*in|sign\s*in)\b", re.IGNORECASE)
PASSWORD_SELECTOR = "input[type='password']:visible"

# Atomic Mail sign-in page (from the user's working login script). The form is two steps: email, then password.
ATOMIC_SIGNIN_PATH = "/app/auth/sign-in"
# Open lands on the mailbox (live-checked): a valid session settles on /app/mailbox/<id>; without one the site
# redirects to /app/auth/sign-in after a few seconds. Visiting /app/auth/sign-in directly never redirects.
ATOMIC_MAILBOX_PATH = "/app/mailbox/"
ATOMIC_PENDING_PATHS = ("/app", "/app/mailbox", "/app/mailbox/loading")
ATOMIC_SIGNIN_HOST = "atomicmail.io"
ATOMIC_USERNAME_SELECTOR = 'input[name="username"]'
ATOMIC_SUBMIT_SELECTOR = 'button[data-testid="login-submit"]'
ATOMIC_PASSWORD_SELECTOR = 'input[data-testid="login-password-input"]'
ATOMIC_SIGNIN_SELECTOR = 'button[data-testid="login-signin-button"]'
ATOMIC_POPUP_CLOSE_SELECTOR = 'button[title="Close"]'
ATOMIC_ERROR_SELECTOR = '[data-testid="login-error-message"]'  # e.g. "Incorrect password or username"
NAV_TIMEOUT_MS = 60_000
STEP_TIMEOUT_MS = 30_000
INBOX_TIMEOUT_S = 60.0
SETTLE_TIMEOUT_S = 20.0  # the live site takes ~4 s to route /app/mailbox/ to the mailbox or to sign-in
SUBMIT_PAUSE_MS = 1800  # the password step renders shortly after the email step is submitted
TYPE_DELAY_MS = 35


def _first_line(exc: BaseException) -> str:
    text = str(exc)
    return text.splitlines()[0] if text else type(exc).__name__


def target_closed(exc: BaseException) -> bool:
    """Playwright's 'Target page, context or browser has been closed' (crash, closed window, evicted context)."""
    return type(exc).__name__ == "TargetClosedError" or "has been closed" in str(exc)


_UNSET = object()  # no browser launched yet (None is a real candidate: Playwright's bundled Chromium)


def _current_url(page: Any) -> str:
    try:
        return page.url or ""
    except Exception:
        return ""


def inbox_loaded(url: str) -> bool:
    """Same check as the user's script: an /app page that is no longer the auth flow."""
    return "/app" in url and "/auth/" not in url and "sign-in" not in url and "sign-up" not in url


def mailbox_settled(url: str) -> bool:
    """True once the site has routed the profile to a real mailbox page (not the bare landing/loading route)."""
    return inbox_loaded(url) and (urlparse(url).path.rstrip("/") or "/") not in ATOMIC_PENDING_PATHS


def _candidate_browser_paths() -> list[Path]:
    """Well-known install locations of Chromium-based browsers (Chrome, Edge, Brave, Chromium)."""
    env = os.environ
    if sys.platform == "win32":
        # Path.home() keeps working even when Git Bash drops the PROGRAMFILES variables from the environment.
        roots = [
            env.get("PROGRAMFILES") or env.get("ProgramFiles"),
            env.get("PROGRAMFILES(X86)") or env.get("ProgramFiles(x86)"),
            env.get("LOCALAPPDATA") or env.get("LocalAppData"),
            r"C:\Program Files",
            r"C:\Program Files (x86)",
            str(Path.home() / "AppData" / "Local"),
        ]
        rel = [
            "Google/Chrome/Application/chrome.exe",
            "Microsoft/Edge/Application/msedge.exe",
            "BraveSoftware/Brave-Browser/Application/brave.exe",
            "Chromium/Application/chrome.exe",
        ]
        paths = [Path(r) / p for r in roots if r for p in rel]
        for name in ("chrome", "msedge", "brave", "brave-browser", "chromium"):
            found = shutil.which(name)
            if found:
                paths.append(Path(found))
        return paths
    if sys.platform == "darwin":
        return [
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            Path("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        ]
    return [
        Path(p) for p in (
            "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser",
            "/usr/bin/microsoft-edge", "/usr/bin/brave-browser", "/snap/bin/chromium",
        )
    ]


def installed_browser_paths() -> list[Path]:
    return [p for p in _candidate_browser_paths() if p.exists()]


def host_matches(url: str, base_url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    base = (urlparse(base_url).hostname or "").lower().removeprefix("www.")
    return bool(host and base) and (host == base or host.endswith("." + base))


def classify_page(url: str, has_password_field: bool, base_url: str) -> str:
    """Heuristic page classification: 'auth_required' or 'logged_in'."""
    if has_password_field:
        return "auth_required"
    u, base = urlparse(url), urlparse(base_url)
    if u.scheme != "https" and not (u.scheme == "http" and base.scheme == "http"):
        return "auth_required"  # plain http (or non-web) is never trusted as an authenticated page
    host, base_host = (u.hostname or "").lower(), (base.hostname or "").lower()
    path = u.path.rstrip("/") or "/"
    base_path = base.path.rstrip("/") or "/"
    if host == base_host and path in ("/", base_path):
        return "auth_required"  # still on the configured landing page: session not confirmed
    if LOGIN_PATH_RE.search(path) or host.startswith(("login.", "auth.", "account.", "signin.")):
        return "auth_required"
    if host_matches(url, base_url):
        # /app, /app/mailbox and /app/mailbox/loading are transient: the site has not confirmed a session yet.
        return "auth_required" if path in ATOMIC_PENDING_PATHS else "logged_in"
    return "auth_required"


APPROVED_CREDENTIAL_HOSTS = frozenset({"atomicmail.io", "www.atomicmail.io"})


def approved_credential_origin(url: str) -> bool:
    """True only for an HTTPS page on the exact Atomic Mail origin (where a stored password may be typed)."""
    parsed = urlparse(url)
    try:
        port = parsed.port
    except ValueError:
        return False
    return (
        parsed.scheme == "https"
        and (parsed.hostname or "").lower() in APPROVED_CREDENTIAL_HOSTS
        and port in (None, 443)
    )


@dataclass
class ActiveContext:
    account_id: int
    profile_id: str
    context: Any
    page: Any
    opened_at: float
    last_used: float
    navigate_attempted: bool = False
    busy: bool = False  # sign-in in progress: neither LRU eviction nor the idle sweep may close it
    state_restored: bool = False  # saved state was loaded into this context on open


class BrowserService:
    def __init__(self, states: BrowserStateStore, settings: Settings, playwright_factory=None) -> None:
        self.states = states
        self.settings = settings
        self._factory = playwright_factory  # injectable for tests
        self._pw: Any = None
        self._browser: Any = None  # one shared Chromium process for every account context
        self._last_exe: Any = _UNSET  # executable that launched the last browser
        self._contexts: dict[int, ActiveContext] = {}
        self._lock = asyncio.Lock()
        self.bulk_active = False  # a bulk auto sign-in run currently owns the free context slots
        # Auto-login timing (seconds / ms); tests shorten these instead of sleeping.
        self.nav_timeout_ms = NAV_TIMEOUT_MS
        self.step_timeout_ms = STEP_TIMEOUT_MS
        self.inbox_timeout_s = INBOX_TIMEOUT_S
        self.settle_timeout_s = SETTLE_TIMEOUT_S
        self.submit_pause_ms = SUBMIT_PAUSE_MS

    def update_settings(self, settings: Settings) -> None:
        self.settings = settings

    async def _ensure_pw(self) -> Any:
        if self._pw is None:
            if self._factory is not None:
                self._pw = await self._factory()
            else:
                from playwright.async_api import async_playwright

                self._pw = await async_playwright().start()
        return self._pw

    def _launch_options(self) -> dict[str, Any]:
        options: dict[str, Any] = {
            "headless": self.settings.browser_headless,
            "args": ["--no-first-run", "--no-default-browser-check"],
        }
        exe = (self.settings.browser_executable or "").strip()
        if exe:
            if not Path(exe).exists():
                raise BrowserError(f"Browser executable not found: {exe}")
            options["executable_path"] = exe
        return options

    def _launch_candidates(self) -> list[str | None]:
        """Executable paths to try: the configured one, else bundled Chromium then installed browsers.

        The executable that launched the last browser is tried last, so a browser that died is not retried first.
        """
        options = self._launch_options()
        if options.get("executable_path"):
            return [options["executable_path"]]  # the user chose this one: no silent fallback
        candidates: list[str | None] = [None, *(str(p) for p in installed_browser_paths())]
        if self._last_exe is not _UNSET and self._last_exe in candidates:
            index = candidates.index(self._last_exe)
            candidates = candidates[index + 1:] + candidates[: index + 1]
        return candidates

    async def _ensure_browser_locked(self) -> Any:
        """Launch the one shared Chromium process lazily; relaunch it after a crash/disconnect."""
        connected = getattr(self._browser, "is_connected", None)
        if self._browser is not None and (connected is None or connected()):
            return self._browser
        self._browser = None
        options = self._launch_options()
        pw = await self._ensure_pw()
        browser = None
        first_error: Exception | None = None
        for exe in self._launch_candidates():
            launch_options = {**options, "executable_path": exe} if exe else options
            try:
                browser = await pw.chromium.launch(**launch_options)
                self._last_exe = exe
                break
            except Exception as exc:
                if first_error is None:
                    first_error = exc
                try:
                    await pw.stop()  # a failed launch can leave the driver unusable
                    self._pw = None
                    pw = await self._ensure_pw()
                except Exception:
                    pass
        if browser is None:
            raw = str(first_error) if first_error is not None else ""
            msg = raw.splitlines()[0] if raw else (type(first_error).__name__ if first_error else "no browser available")
            raise BrowserError(
                f"Could not start browser: {msg}. Choose a working Browser executable in Settings "
                "(Chrome, Edge, Brave or Chromium) or run `uv run playwright install chromium`."
            ) from first_error
        self._browser = browser
        try:
            browser.on("disconnected", lambda *_: self._browser_disconnected(browser))
        except Exception:
            pass
        return browser

    def _browser_disconnected(self, browser: Any) -> None:
        # The shared process died: its contexts are gone; the next open relaunches and restores saved state.
        if self._browser is browser:
            self._browser = None
            self._contexts.clear()

    def get(self, account_id: int) -> ActiveContext | None:
        return self._contexts.get(account_id)

    def active(self) -> list[ActiveContext]:
        return sorted(self._contexts.values(), key=lambda c: c.last_used, reverse=True)

    def touch(self, account_id: int) -> None:
        ctx = self._contexts.get(account_id)
        if ctx is not None:
            ctx.last_used = time.time()

    def set_busy(self, account_id: int, busy: bool) -> None:
        """Mark a running context as being signed in (or done) so eviction and the sweep skip it."""
        ctx = self._contexts.get(account_id)
        if ctx is not None:
            ctx.busy = busy

    def _forget(self, account_id: int, ctx: ActiveContext) -> None:
        if self._contexts.get(account_id) is ctx:
            self._contexts.pop(account_id, None)

    def _context_alive(self, ctx: ActiveContext) -> bool:
        """False once the user closed the window/tab or the shared browser died without a close event reaching us.

        Playwright's Page.is_closed() is synchronous; a context with no pages left is also dead (user closed the window).
        """
        browser = self._browser
        connected = getattr(browser, "is_connected", None)
        if browser is not None and connected is not None and not connected():
            return False
        if getattr(ctx.context, "closed", False):  # test doubles
            return False
        is_closed = getattr(ctx.page, "is_closed", None)
        if is_closed is not None:
            try:
                if is_closed():
                    return False
            except Exception:
                return False
        pages = getattr(ctx.context, "pages", None)
        if isinstance(pages, list) and not pages:
            return False
        return True

    def is_alive(self, account_id: int) -> bool:
        """True when the account still has a running context whose window/tab was not closed."""
        ctx = self._contexts.get(account_id)
        return ctx is not None and self._context_alive(ctx)

    async def save_state(self, account_id: int, *, timeout_s: float = 15.0) -> bool:
        """Read this account's cookies/storage/IndexedDB and save them encrypted. Raises BrowserError on failure."""
        ctx = self._contexts.get(account_id)
        if ctx is None:
            return False
        try:
            state = await asyncio.wait_for(ctx.context.storage_state(indexed_db=True), timeout=timeout_s)
        except Exception as exc:
            raise BrowserError(
                f"Could not read the browser state for {ctx.profile_id}: {type(exc).__name__}. The context was kept open."
            ) from None
        await self.states.save(ctx.profile_id, state)
        ctx.state_restored = True
        return True

    async def _close_locked(self, ctx: ActiveContext, *, save: bool = True) -> None:
        if save and self._contexts.get(ctx.account_id) is ctx:
            await self.save_state(ctx.account_id)  # BrowserError: the context stays open and tracked
        self._contexts.pop(ctx.account_id, None)
        try:
            await ctx.context.close()
        except Exception as exc:  # browser may already be gone
            log.debug("Closing context for account %s raised %s", ctx.account_id, type(exc).__name__)

    async def open(self, account_id: int, profile_id: str, *, busy: bool = False) -> ActiveContext:
        """Return the account's running context, creating an isolated one lazily and evicting the LRU idle one if full.

        The context is non-persistent: this account's encrypted saved state is restored into it. busy=True
        marks the context as being signed in right now, so eviction/sweep leave it alone.
        """
        async with self._lock:
            existing = self._contexts.get(account_id)
            if existing is not None:
                if self._context_alive(existing):
                    existing.last_used = time.time()
                    if busy:
                        existing.busy = True
                    return existing
                # The window was closed behind our back: forget the dead context and open a fresh one.
                self._contexts.pop(account_id, None)
                try:
                    await existing.context.close()
                except Exception:
                    pass

            settings = self.settings
            self._launch_options()  # validate the configured executable before any state or browser work
            limit = max(1, settings.max_active_contexts)
            while len(self._contexts) >= limit:
                idle = [c for c in self._contexts.values() if not c.busy]
                if not idle:
                    break  # every running context is mid-login: allow a temporary excess, capped by the caller's pool
                if busy:
                    # A bulk sign-in worker must never evict a context the user already had open.
                    raise BrowserError(
                        f"Browser session limit ({limit}) is in use by other open contexts. "
                        "Close one on Sessions or raise Maximum active contexts in Settings."
                    )
                oldest = min(idle, key=lambda c: c.last_used)
                await self._close_locked(oldest)  # saves the evicted account's state first

            storage_state = await self.states.load(profile_id)
            context_options: dict[str, Any] = {}
            if storage_state is not None:
                context_options["storage_state"] = storage_state
            context = None
            last_exc: Exception | None = None
            for _attempt in range(2):
                browser = await self._ensure_browser_locked()
                try:
                    context = await browser.new_context(**context_options)
                    break
                except Exception as exc:
                    last_exc = exc
                    if not target_closed(exc):
                        break
                    self._browser = None  # the shared browser died instead: relaunch and try once more
            if context is None:
                raise BrowserError(f"Could not open a browser context: {_first_line(last_exc)}")
            try:
                context.set_default_timeout(15000)
            except Exception:
                pass
            page = context.pages[0] if context.pages else await context.new_page()
            now = time.time()
            ctx = ActiveContext(
                account_id=account_id,
                profile_id=profile_id,
                context=context,
                page=page,
                opened_at=now,
                last_used=now,
                busy=busy,
                state_restored=storage_state is not None,
            )
            self._contexts[account_id] = ctx
            context.on("close", lambda *_: self._forget(account_id, ctx))
            self._watch_page(ctx, page)
            return ctx

    def _watch_page(self, ctx: ActiveContext, page: Any) -> None:
        """Detect a user-closed window/tab at once: re-attach a remaining tab, else forget the dead context."""
        try:
            page.on("close", lambda *_args, c=ctx, p=page: self._page_closed(c, p))
        except Exception:
            pass  # test double without events: liveness is still checked on the next open()

    def _page_closed(self, ctx: ActiveContext, page: Any) -> None:
        if self._contexts.get(ctx.account_id) is not ctx or ctx.page is not page:
            return
        pages = getattr(ctx.context, "pages", None)
        if isinstance(pages, list) and pages and not getattr(ctx.context, "closed", False):
            ctx.page = pages[-1]
            self._watch_page(ctx, ctx.page)
        else:
            self._contexts.pop(ctx.account_id, None)

    async def reopen(self, account_id: int, profile_id: str, *, busy: bool = False) -> ActiveContext:
        """Open again after the context/browser was closed mid-use: drop the dead one, relaunch if needed, restore state."""
        async with self._lock:
            old = self._contexts.pop(account_id, None)
            if old is not None:
                try:
                    await old.context.close()
                except Exception:
                    pass
            connected = getattr(self._browser, "is_connected", None)
            if self._browser is not None and connected is not None and not connected():
                self._browser = None
        return await self.open(account_id, profile_id, busy=busy)

    async def close(self, account_id: int, *, save: bool = True) -> bool:
        """Close one account's context (saving its encrypted state first). Returns False when it was not open."""
        async with self._lock:
            ctx = self._contexts.get(account_id)
            if ctx is None:
                return False
            await self._close_locked(ctx, save=save)
            return True

    async def release(self, account_id: int) -> bool:
        """Drop a context without saving its state again (closes a bulk-sign-in profile whose close failed)."""
        async with self._lock:
            ctx = self._contexts.get(account_id)
            if ctx is None:
                return False
            await self._close_locked(ctx, save=False)
            return True

    async def clear_cookies(self, account_id: int) -> bool:
        """Drop the context's cookies and saved state so the next visit shows the sign-in form (used by Re-sign in)."""
        ctx = self._contexts.get(account_id)
        if ctx is None:
            return False
        ok = True
        try:
            await ctx.context.clear_cookies()
        except Exception:
            ok = False
        try:
            await self.states.delete(ctx.profile_id)
            ctx.state_restored = False
        except BrowserError:
            ok = False
        return ok

    async def close_all(self) -> None:
        failures: list[str] = []
        async with self._lock:
            for ctx in list(self._contexts.values()):
                if self._contexts.get(ctx.account_id) is not ctx:
                    continue  # removed by its own close callback (e.g. the user closed the window)
                try:
                    await self._close_locked(ctx)
                except BrowserError as exc:
                    failures.append(str(exc))
                    self._contexts.pop(ctx.account_id, None)
                    try:
                        await ctx.context.close()
                    except Exception:
                        pass
            browser, self._browser = self._browser, None
            self._last_exe = _UNSET
            if browser is not None:
                try:
                    await browser.close()
                except Exception:
                    pass
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception:
                pass
            self._pw = None
        if failures:
            raise BrowserError(
                f"Closed the browser, but browser state could not be saved for {len(failures)} account(s): {failures[0]}"
            )

    async def sweep_inactive(self) -> list[int]:
        """Close contexts unused for longer than the configured inactivity timeout, saving each one's state first."""
        cutoff = self.settings.session_inactivity_timeout_min * 60
        now = time.time()
        closed: list[int] = []
        failures: list[str] = []
        async with self._lock:
            for ctx in list(self._contexts.values()):
                if now - ctx.last_used > cutoff and not ctx.busy:
                    try:
                        await self._close_locked(ctx)
                    except BrowserError as exc:
                        failures.append(str(exc))  # state not saved: keep this context open
                        continue
                    closed.append(ctx.account_id)
        if failures:
            raise BrowserError(
                f"Closed {len(closed)} idle context(s), but could not save the rest: {failures[0]}"
            )
        return closed

    async def _has_password_field(self, page: Any) -> bool:
        for selector in (PASSWORD_SELECTOR, ATOMIC_PASSWORD_SELECTOR):
            try:
                if await page.locator(selector).count() > 0:
                    return True
            except Exception:
                continue
        return False

    def signin_url(self) -> str:
        """The configured login URL, upgraded to the direct sign-in page when it is still the site root."""
        url = self.settings.login_url
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().removeprefix("www.")
        if host == ATOMIC_SIGNIN_HOST and (parsed.path.rstrip("/") or "/") == "/":
            return url.rstrip("/") + ATOMIC_SIGNIN_PATH
        return url

    def mailbox_url(self) -> str:
        """Atomic Mail's mailbox entry; empty for any other configured host."""
        parsed = urlparse(self.settings.login_url)
        host = (parsed.hostname or "").lower().removeprefix("www.")
        if host == ATOMIC_SIGNIN_HOST:
            return f"{parsed.scheme or 'https'}://{parsed.netloc}{ATOMIC_MAILBOX_PATH}"
        return ""

    def entry_url(self) -> str:
        """Where an open starts: the mailbox for Atomic Mail (the site routes to sign-in when there is no session)."""
        return self.mailbox_url() or self.signin_url()

    async def _settle_entry(self, page: Any, timeout_s: float | None = None) -> None:
        """Wait while the site is still routing the freshly opened profile (/app, /app/mailbox, .../loading).

        Ends on any other URL: the real mailbox (/app/mailbox/<id>) or the sign-in page.
        """
        deadline = time.monotonic() + (self.settle_timeout_s if timeout_s is None else timeout_s)
        while True:
            url = _current_url(page)
            if not (inbox_loaded(url) and not mailbox_settled(url)):
                return
            if time.monotonic() >= deadline:
                return
            await page.wait_for_timeout(250)

    async def goto_login(self, ctx: ActiveContext) -> Any:
        """Open the entry URL (the mailbox for Atomic Mail); on a landing page, follow one visible Log in link."""
        page = ctx.page
        target = self.entry_url()
        try:
            await page.goto(target, wait_until="domcontentloaded")
        except Exception as exc:
            raise BrowserError(f"Could not open {target}: {_first_line(exc)}") from exc
        # The site routes /app/mailbox/ client-side and renders the sign-in fields client-side, so wait for it to settle.
        await self._settle_entry(page)
        url = _current_url(page)
        if inbox_loaded(url) or LOGIN_PATH_RE.search(urlparse(url).path):
            # Mailbox open (valid session), still routing (a stuck loading route is judged by classify()), or the
            # site's own sign-in page: nothing to follow.
            return page
        if await self._has_password_field(page) or await self._has_username_field(page):
            return page
        try:
            link = page.locator("a, button").filter(has_text=LOGIN_LINK_RE).first
            await link.wait_for(state="visible", timeout=4000)
            async with ctx.context.expect_page(timeout=3000) as popup:
                await link.click()
            new_page = popup.value  # Playwright's EventInfo.value is the Page itself
            await new_page.wait_for_load_state("domcontentloaded")
            ctx.page = new_page
            self._watch_page(ctx, new_page)
            return new_page
        except Exception:
            pass
        # Same-tab navigation, or no recognizable link: stay on whatever the context shows now.
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:
            pass
        pages = ctx.context.pages
        if pages and page not in pages:
            ctx.page = pages[-1]
        return ctx.page

    async def classify(self, ctx: ActiveContext) -> str:
        page = ctx.page
        url = _current_url(page)
        if (not url or url == "about:blank") and not await self._has_password_field(page):
            return "unknown"  # fresh blank tab, nothing loaded yet: not evidence of an expired session
        if inbox_loaded(url) and not mailbox_settled(url):
            await self._settle_entry(page)  # landing/loading route: let the site finish routing before judging the session
            url = _current_url(page)
        return classify_page(url, await self._has_password_field(page), self.settings.login_url)

    async def _has_username_field(self, page: Any) -> bool:
        try:
            return await page.locator(ATOMIC_USERNAME_SELECTOR).count() > 0
        except Exception:
            return False

    async def _visible(self, page: Any, selector: str) -> Any:
        """First locator for selector if present and visible, else None."""
        try:
            loc = page.locator(selector).first
            if await loc.count() and await loc.is_visible():
                return loc
        except Exception:
            pass
        return None

    async def _type(self, loc: Any, value: str) -> None:
        await loc.click()
        await loc.fill("")
        await loc.press_sequentially(value, delay=TYPE_DELAY_MS)  # Locator.type is deprecated

    async def _close_promo_popup(self, page: Any) -> bool:
        try:
            btn = page.locator(ATOMIC_POPUP_CLOSE_SELECTOR).first
            if await btn.count() > 0:
                await btn.wait_for(state="visible", timeout=3000)
                await btn.click()
                return True
        except Exception:
            pass
        return False

    async def _sign_in_error(self, page: Any) -> str:
        """Visible sign-in error text (e.g. 'Incorrect password or username'), or '' if none."""
        try:
            loc = page.locator(ATOMIC_ERROR_SELECTOR).first
            if await loc.count() and await loc.is_visible():
                return " ".join(((await loc.inner_text()) or "").split())[:160]
        except Exception:
            pass
        return ""

    async def _wait_for_inbox(self, page: Any, timeout: float = INBOX_TIMEOUT_S) -> str:
        """Wait for the mailbox after pressing Sign In.

        Returns 'inbox' when the mailbox loaded, 'rejected' when the site shows a sign-in error
        (wrong password, CAPTCHA/MFA refused...), or 'timeout' when neither happened in time.
        """
        deadline = time.monotonic() + timeout
        while True:
            # Only a settled mailbox page counts: /app, /app/mailbox and /app/mailbox/loading are still routing.
            if mailbox_settled(_current_url(page)):
                return "inbox"
            if await self._sign_in_error(page):
                return "rejected"
            if time.monotonic() >= deadline:
                return "timeout"
            await asyncio.sleep(0.5)

    async def auto_login(self, ctx: ActiveContext, email: str, password: str) -> dict[str, Any]:
        """Type the stored credential into the official two-step sign-in form and submit it.

        Stops and hands back to the user as soon as anything unexpected appears (CAPTCHA, MFA, changed
        form): it never fills or bypasses those. Returns {outcome, url, message} where outcome is
        'logged_in', 'rejected' (the site showed a sign-in error), 'submitted' (sign-in clicked, mailbox not
        detected in time) or 'manual'.
        """
        page = ctx.page
        result: dict[str, Any] = {"outcome": "manual", "url": "", "message": ""}

        def done(outcome: str, message: str) -> dict[str, Any]:
            try:
                result["url"] = page.url or ""
            except Exception:
                pass
            result["outcome"], result["message"] = outcome, message
            return result

        target = self.entry_url()
        try:
            await page.goto(target, wait_until="domcontentloaded", timeout=self.nav_timeout_ms)
        except Exception as exc:
            raise BrowserError(f"Could not open {target}: {_first_line(exc)}") from exc  # target_closed() retries once
        await self._settle_entry(page)
        start_url = _current_url(page)
        if not start_url or start_url == "about:blank":
            # The navigation ended on a blank tab: load the entry once more before handing over to the user.
            try:
                await page.goto(target, wait_until="domcontentloaded", timeout=self.nav_timeout_ms)
            except Exception as exc:
                raise BrowserError(f"Could not open {target}: {_first_line(exc)}") from exc
            await self._settle_entry(page)
            start_url = _current_url(page)
        if mailbox_settled(start_url):
            return done("logged_in", "Already signed in; the mailbox is open.")
        if not approved_credential_origin(start_url):
            return done("manual", "The page is not the HTTPS Atomic Mail sign-in page. Finish the sign-in in the browser window.")
        host = (urlparse(start_url).hostname or "").lower().removeprefix("www.")
        if host != ATOMIC_SIGNIN_HOST:
            return done("manual", f"The sign-in page did not load ({host or 'no host'}). Finish the sign-in in the browser window.")

        deadline = time.monotonic() + self.step_timeout_ms / 1000

        async def wait_visible(selector: str) -> Any:
            while True:
                loc = await self._visible(page, selector)
                if loc is not None or mailbox_settled(_current_url(page)) or time.monotonic() >= deadline:
                    return loc
                await asyncio.sleep(0.25)

        # Step 1: username, then the submit button that reveals the password step.
        un = await wait_visible(ATOMIC_USERNAME_SELECTOR)
        if mailbox_settled(_current_url(page)):
            return done("logged_in", "Already signed in; the mailbox is open.")
        if un is None:
            return done("manual", "No sign-in form was found on the page. Finish the sign-in in the browser window.")
        try:
            await self._type(un, email)
            submit = page.locator(ATOMIC_SUBMIT_SELECTOR).first
            await submit.wait_for(state="visible", timeout=self.step_timeout_ms)
            await submit.click()
        except Exception as exc:
            return done("manual", f"Could not submit the email step ({_first_line(exc)}). Finish the sign-in in the browser window.")
        await page.wait_for_timeout(self.submit_pause_ms)

        # Step 2: password, then the sign-in button.
        deadline = time.monotonic() + self.step_timeout_ms / 1000
        pw = await wait_visible(ATOMIC_PASSWORD_SELECTOR)
        if mailbox_settled(_current_url(page)):
            return done("logged_in", "Already signed in; the mailbox is open.")
        if pw is None:
            return done("manual", "The password step did not appear. Finish the sign-in in the browser window.")
        if not approved_credential_origin(_current_url(page)):
            return done("manual", "The page left the HTTPS Atomic Mail sign-in origin. Finish the sign-in in the browser window.")
        try:
            await self._type(pw, password)
            signin = page.locator(ATOMIC_SIGNIN_SELECTOR).first
            await signin.wait_for(state="visible", timeout=self.step_timeout_ms)
            await signin.click()
        except Exception as exc:
            return done("manual", f"Could not submit the password step ({_first_line(exc)}). Finish the sign-in in the browser window.")

        waited = await self._wait_for_inbox(page, self.inbox_timeout_s)
        if waited == "rejected":
            error = await self._sign_in_error(page)
            return done(
                "rejected",
                f"The site rejected the sign-in: {error or 'see the message in the browser window'}",
            )
        if waited != "inbox":
            return done("submitted", "Sign-in was submitted, but the mailbox did not load. Check the browser window.")
        await page.wait_for_timeout(1500)
        await self._close_promo_popup(page)
        return done("logged_in", "Signed in; the mailbox is open.")
