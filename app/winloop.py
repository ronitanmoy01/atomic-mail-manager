"""Uvicorn loop factory: ProactorEventLoop on Windows even with --reload.

uvicorn picks SelectorEventLoop on Windows when reload/workers are on, and SelectorEventLoop cannot
start subprocesses - which breaks Playwright (subprocess_exec -> NotImplementedError).

Passed as `loop="app.winloop:proactor_loop_factory"`. Uvicorn returns a custom dotted-path object
as-is to `asyncio.Runner(loop_factory=...)`, which calls it with no arguments and expects an event
loop instance, so this takes no arguments and returns a ProactorEventLoop.
"""

from __future__ import annotations

import asyncio


def proactor_loop_factory() -> asyncio.AbstractEventLoop:
    return asyncio.ProactorEventLoop()
