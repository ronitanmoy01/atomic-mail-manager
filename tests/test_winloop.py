"""Windows loop factory: uvicorn --reload still gets a ProactorEventLoop (Playwright needs subprocesses)."""

from __future__ import annotations

import asyncio
import sys

import pytest
import uvicorn

from app import winloop


@pytest.mark.skipif(sys.platform != "win32", reason="ProactorEventLoop only exists on Windows")
def test_proactor_loop_factory_returns_proactor_event_loop():
    loop = winloop.proactor_loop_factory()
    try:
        assert isinstance(loop, asyncio.ProactorEventLoop)
    finally:
        loop.close()


def test_uvicorn_config_resolves_custom_loop_factory():
    config = uvicorn.Config(
        "app.main:app_factory", factory=True, reload=True, loop="app.winloop:proactor_loop_factory"
    )
    assert config.get_loop_factory() is winloop.proactor_loop_factory
