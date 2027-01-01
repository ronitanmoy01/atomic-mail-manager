"""FastAPI application factory: localhost-only dashboard with CSRF cookies, lock and lifespan."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
from collections.abc import AsyncIterator
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.requests import ClientDisconnect

from .config import CSRF_COOKIE, Settings, default_data_dir, load_settings
from .models import Account
from .routers import accounts, dashboard, exports, groups, imports, sessions
from .routers import settings as settings_router
from .runtime import AppState, build_state
from .services import activity_service
from .services.errors import BrowserError
from .version import __version__
from .web import CsrfError, LockedError

log = logging.getLogger("amm")
STATIC_DIR = Path(__file__).parent / "static"


async def _housekeeping(state: AppState) -> None:
    """Periodically close idle browser contexts (each one's session state is saved first)."""
    while True:
        await asyncio.sleep(60)
        try:
            closed: list[int] = []
            failure = ""
            try:
                closed = await state.browser.sweep_inactive()
            except BrowserError as exc:
                failure = str(exc)
            if closed or failure:
                with state.sessions() as db:
                    for account_id in closed:
                        account = db.get(Account, account_id)
                        if account is not None:
                            activity_service.log(
                                db, "browser_closed", "Closed idle browser context; session state saved", account=account
                            )
                    if failure:
                        activity_service.log(db, "browser_state_failed", failure, level="error")
                    db.commit()
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # housekeeping must never kill the server
            log.warning("Housekeeping error: %s", type(exc).__name__)


def create_app(
    data_dir: Path | None = None,
    settings: Settings | None = None,
    browser_factory=None,
    credential_backend=None,
) -> FastAPI:
    target = Path(data_dir) if data_dir is not None else default_data_dir()
    target.mkdir(parents=True, exist_ok=True)
    if settings is None:
        settings = load_settings(target / "settings.json")
    state = build_state(target, settings, browser_factory=browser_factory, credential_backend=credential_backend)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(_housekeeping(state))
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
            with contextlib.suppress(Exception):
                await asyncio.wait_for(state.browser.close_all(), timeout=20)
            with contextlib.suppress(Exception):
                state.engine.dispose()

    app = FastAPI(
        title="Atomic Mail Manager",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.amm = state

    STATIC_DIR.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.middleware("http")
    async def csrf_cookie(request: Request, call_next):
        token = request.cookies.get(CSRF_COOKIE) or secrets.token_urlsafe(32)
        request.state.csrf_token = token
        response = await call_next(request)
        if not request.url.path.startswith("/static/") and request.cookies.get(CSRF_COOKIE) != token:
            response.set_cookie(CSRF_COOKIE, token, httponly=False, samesite="lax", path="/", max_age=31_536_000)
        return response

    @app.exception_handler(CsrfError)
    async def _csrf_failed(request: Request, exc: CsrfError) -> PlainTextResponse:
        return PlainTextResponse("CSRF check failed. Reload the page and try again.", status_code=403)

    @app.exception_handler(LockedError)
    async def _locked(request: Request, exc: LockedError) -> RedirectResponse:
        return RedirectResponse("/lock", status_code=303)

    @app.exception_handler(ClientDisconnect)
    async def _client_disconnect(request: Request, exc: ClientDisconnect) -> Response:
        """Browser aborted or reloaded a POST mid-body; answer quietly instead of logging an ASGI traceback."""
        return Response(status_code=499)

    app.include_router(dashboard.router)
    app.include_router(accounts.router)
    app.include_router(groups.router)
    app.include_router(sessions.router)
    app.include_router(settings_router.router)
    app.include_router(imports.router)
    app.include_router(exports.router)
    return app


def app_factory() -> FastAPI:
    """Uvicorn factory (used with --reload and `uvicorn app.main:app_factory --factory`)."""
    return create_app()
