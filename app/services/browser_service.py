"""Isolated persistent Playwright browser contexts: one Chromium profile directory per account.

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
from ..security import restrict_dir
from .errors import BrowserError

log = logging.getLogger(__name__)

LOGIN_PATH_RE = re.compile(
    r"(login|log-in|signin|sign-in|logout|log-out|signout|sign-out|/auth|/account/login)", re.IGNORECASE
)
LOGIN_LINK_RE = re.compile(r"\b(log\s*in|sign\s*in)\b", re.IGNORECASE)
PASSWORD_SELECTOR = "input[type='password']:visible"
EMAIL_SELECTORS = (
    "input[type='email']:visible",
    "input[name*='email' i]:visible",
    "input[autocomplete='username']:visible",
    "input[autocomplete='email']:visible",
    "input[type='text']:visible",
)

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


@dataclass
class ActiveContext:
    account_id: int
    context: Any
    page: Any
    opened_at: float
    last_used: float
    navigate_attempted: bool = False
    busy: bool = False  # sign-in in progress: neither LRU eviction nor the idle sweep may close it


class BrowserService:
    def __init__(self, profiles_dir: Path, settings: Settings, playwright_factory=None) -> None:
        self.profiles_dir = profiles_dir
        self.settings = settings
        self._factory = playwright_factory  # injectable for tests
        self._pw: Any = None
        self._contexts: dict[int, ActiveContext] = {}
        self._lock = asyncio.Lock()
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

    async def _close_locked(self, ctx: ActiveContext) -> None:
        self._contexts.pop(ctx.account_id, None)
        try:
            await ctx.context.close()
        except Exception as exc:  # browser may already be gone
            log.debug("Closing context for account %s raised %s", ctx.account_id, type(exc).__name__)

    async def open(self, account_id: int, profile_id: str, *, busy: bool = False) -> ActiveContext:
        """Return the account's running context, launching it lazily and evicting the LRU idle one if full.

        busy=True marks the context as being signed in right now, so eviction/sweep leave it alone.
        """
        async with self._lock:
            existing = self._contexts.get(account_id)
            if existing is not None:
                existing.last_used = time.time()
                if busy:
                    existing.busy = True
                return existing

            settings = self.settings
            while len(self._contexts) >= max(1, settings.max_active_contexts):
                idle = [c for c in self._contexts.values() if not c.busy]
                if not idle:
                    break  # every running context is mid-login: allow a temporary excess, capped by the caller's pool
                oldest = min(idle, key=lambda c: c.last_used)
                await self._close_locked(oldest)

            profile_dir = self.profiles_dir / profile_id
            profile_dir.mkdir(parents=True, exist_ok=True)
            restrict_dir(profile_dir)

            options: dict[str, Any] = {
                "user_data_dir": str(profile_dir),
                "headless": settings.browser_headless,
                "args": ["--no-first-run", "--no-default-browser-check"],
            }
            exe = (settings.browser_executable or "").strip()
            if exe:
                if not Path(exe).exists():
                    raise BrowserError(f"Browser executable not found: {exe}")
                options["executable_path"] = exe
            pw = await self._ensure_pw()
            try:
                context = await pw.chromium.launch_persistent_context(**options)
            except Exception as exc:
                raw = str(exc)
                if "Executable doesn't exist" in raw and not options.get("executable_path"):
                    # No explicit browser and no bundled Chromium: try installed Chromium-based browsers.
                    for fallback in installed_browser_paths():
                        try:
                            context = await pw.chromium.launch_persistent_context(**{**options, "executable_path": str(fallback)})
                            break
                        except Exception:
                            continue
                    else:
                        context = None
                    if context is None:
                        msg = (
                            "Playwright Chromium is not installed and no Chrome/Edge/Brave was found. "
                            "Run `uv run playwright install chromium` or set a Browser executable in Settings."
                        )
                        raise BrowserError(f"Could not start browser: {msg}") from exc
                else:
                    msg = raw.splitlines()[0] if raw else type(exc).__name__
                    raise BrowserError(f"Could not start browser: {msg}") from exc

            try:
                context.set_default_timeout(15000)
            except Exception:
                pass
            page = context.pages[0] if context.pages else await context.new_page()
            now = time.time()
            ctx = ActiveContext(account_id=account_id, context=context, page=page, opened_at=now, last_used=now, busy=busy)
            self._contexts[account_id] = ctx
            context.on("close", lambda *_: self._forget(account_id, ctx))
            return ctx

    async def close(self, account_id: int) -> bool:
        async with self._lock:
            ctx = self._contexts.get(account_id)
            if ctx is None:
                return False
            await self._close_locked(ctx)
            return True

    async def clear_cookies(self, account_id: int) -> bool:
        """Drop the profile's cookies so the next visit shows the sign-in form (used by Re-sign in)."""
        ctx = self._contexts.get(account_id)
        if ctx is None:
            return False
        try:
            await ctx.context.clear_cookies()
            return True
        except Exception:
            return False

    async def close_all(self) -> None:
        async with self._lock:
            for ctx in list(self._contexts.values()):
                await self._close_locked(ctx)
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception:
                pass
            self._pw = None

    async def sweep_inactive(self) -> list[int]:
        """Close contexts unused for longer than the configured inactivity timeout. Profiles are kept."""
        cutoff = self.settings.session_inactivity_timeout_min * 60
        now = time.time()
        closed: list[int] = []
        async with self._lock:
            for ctx in list(self._contexts.values()):
                if now - ctx.last_used > cutoff and not ctx.busy:
                    await self._close_locked(ctx)
                    closed.append(ctx.account_id)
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
            try:
                if await page.locator(ATOMIC_POPUP_CLOSE_SELECTOR).count() > 0:
                    return "inbox"
            except Exception:
                pass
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
            raise BrowserError(f"Could not open {target}: {_first_line(exc)}") from exc
        await self._settle_entry(page)
        start_url = _current_url(page)
        if mailbox_settled(start_url):
            return done("logged_in", "Already signed in; the mailbox is open.")
        host = (urlparse(start_url).hostname or "").lower().removeprefix("www.")
        if host != ATOMIC_SIGNIN_HOST:
            return done("manual", f"The sign-in page did not load ({host or 'no host'}). Finish signing in manually.")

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
            return done("manual", "No sign-in form was found on the page. Finish signing in manually.")
        try:
            await self._type(un, email)
            submit = page.locator(ATOMIC_SUBMIT_SELECTOR).first
            await submit.wait_for(state="visible", timeout=self.step_timeout_ms)
            await submit.click()
        except Exception as exc:
            return done("manual", f"Could not submit the email step ({_first_line(exc)}). Finish signing in manually.")
        await page.wait_for_timeout(self.submit_pause_ms)

        # Step 2: password, then the sign-in button.
        deadline = time.monotonic() + self.step_timeout_ms / 1000
        pw = await wait_visible(ATOMIC_PASSWORD_SELECTOR)
        if mailbox_settled(_current_url(page)):
            return done("logged_in", "Already signed in; the mailbox is open.")
        if pw is None:
            return done("manual", "The password step did not appear. Finish signing in manually.")
        try:
            await self._type(pw, password)
            signin = page.locator(ATOMIC_SIGNIN_SELECTOR).first
            await signin.wait_for(state="visible", timeout=self.step_timeout_ms)
            await signin.click()
        except Exception as exc:
            return done("manual", f"Could not submit the password step ({_first_line(exc)}). Finish signing in manually.")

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

    async def fill_credentials(self, ctx: ActiveContext, email: str, password: str) -> dict[str, bool]:
        """Fill, but never submit, the login form. The user reviews and submits it manually."""
        page = ctx.page
        filled = {"email": False, "password": False}
        if not await self._has_password_field(page):
            return filled
        for selector in EMAIL_SELECTORS:
            loc = page.locator(selector).first
            try:
                if await loc.count() and await loc.is_visible():
                    await loc.fill(email)
                    filled["email"] = True
                    break
            except Exception:
                continue
        pw = page.locator(PASSWORD_SELECTOR).first
        try:
            if await pw.count():
                await pw.fill(password)
                filled["password"] = True
        except Exception:
            pass
        return filled
