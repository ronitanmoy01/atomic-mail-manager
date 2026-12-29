"""Shared web helpers: templates, flash redirects, CSRF and lock dependencies."""

from __future__ import annotations

import hmac
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from fastapi import Depends, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from .config import CSRF_COOKIE
from .repositories import AccountRepository
from .runtime import AppState
from .version import __version__

TEMPLATES_DIR = Path(__file__).parent / "templates"
STATIC_DIR = Path(__file__).parent / "static"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


def static_version(rel: str) -> str:
    """Bust browser caches whenever a static file changes (mtime changes on deploy/patch)."""
    try:
        return str(int((STATIC_DIR / rel).stat().st_mtime))
    except OSError:
        return __version__


templates.env.globals["static_version"] = static_version


def _fmt_dt(value: Any, seconds: bool = False) -> str:
    if value is None:
        return "—"
    if isinstance(value, str):
        return value
    if isinstance(value, datetime):
        fmt = "%Y-%m-%d %H:%M:%S UTC" if seconds else "%Y-%m-%d %H:%M"
        return value.strftime(fmt)
    return str(value)


templates.env.filters["dt"] = lambda v: _fmt_dt(v, False)
templates.env.filters["dt_full"] = lambda v: _fmt_dt(v, True)
templates.env.filters["bytesize"] = lambda n: (
    f"{n} B" if n < 1024 else f"{n / 1024:.1f} KB" if n < 1024 * 1024 else f"{n / (1024 * 1024):.1f} MB"
)


class CsrfError(Exception):
    """Raised when a mutating request lacks a valid CSRF token."""


class LockedError(Exception):
    """Raised when the dashboard is locked and a protected route is requested."""


def get_state(request: Request) -> AppState:
    return request.app.state.amm


def get_db(request: Request) -> Iterator[Session]:
    db = get_state(request).sessions()
    try:
        yield db
    finally:
        db.close()


def csrf_token_for(request: Request) -> str:
    token = getattr(request.state, "csrf_token", None)
    if token:
        return token
    return request.cookies.get(CSRF_COOKIE, "")


async def require_csrf(request: Request) -> None:
    expected = csrf_token_for(request)
    sent = request.headers.get("x-csrf-token") or ""
    if not sent:
        content_type = request.headers.get("content-type", "")
        if content_type.startswith(("application/x-www-form-urlencoded", "multipart/form-data")):
            form = await request.form()
            sent = str(form.get("csrf_token") or "")
    if not expected or not sent or not hmac.compare_digest(sent, expected):
        raise CsrfError()


def require_unlocked(request: Request) -> None:
    lock = get_state(request).lock
    if lock.maybe_auto_lock():
        raise LockedError()
    lock.touch()


# Router-level dependency lists.
UNLOCKED = [Depends(require_unlocked)]
UNLOCKED_CSRF = [Depends(require_unlocked), Depends(require_csrf)]
CSRF_ONLY = [Depends(require_csrf)]


def safe_next(raw: str | None, fallback: str = "/") -> str:
    """Only allow same-site absolute paths as redirect targets."""
    if not raw:
        return fallback
    candidate = raw.strip()
    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc or not candidate.startswith("/") or candidate.startswith("//"):
        return fallback
    return candidate


def with_flash(url: str, msg: str = "", level: str = "success") -> str:
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in ("msg", "level")]
    if msg:
        query.append(("msg", msg))
        query.append(("level", level))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def flash_redirect(url: str, msg: str = "", level: str = "success") -> RedirectResponse:
    return RedirectResponse(with_flash(url, msg, level), status_code=303)


def redirect_to(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303)


def base_context(request: Request, db: Session | None = None) -> dict[str, Any]:
    state = get_state(request)
    own_db = db is None
    if own_db:
        db = state.sessions()
    try:
        counts = AccountRepository(db).counts()
    finally:
        if own_db:
            db.close()
    nav = dict(counts)
    nav["sessions_active"] = len(state.browser.active())
    nav["max_contexts"] = state.settings.max_active_contexts
    cookie_theme = request.cookies.get("amm_theme", "")
    theme = cookie_theme if cookie_theme in ("light", "dark") else state.settings.theme
    return {
        "request": request,
        "app_name": state.settings.app_name,
        "app_version": __version__,
        "theme": theme,
        "csrf_token": csrf_token_for(request),
        "nav": nav,
        "current_path": request.url.path,
        "msg": request.query_params.get("msg", ""),
        "level": request.query_params.get("level", "success") or "success",
    }


def render(
    request: Request,
    template: str,
    context: dict[str, Any] | None = None,
    *,
    db: Session | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    ctx = base_context(request, db)
    if context:
        ctx.update(context)
    return templates.TemplateResponse(request, template, ctx, status_code=status_code)


def utcfrom(ts: float) -> datetime:
    return datetime.fromtimestamp(ts, UTC).replace(tzinfo=None)
