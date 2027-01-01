"""`am` / `atomic-manager` command line entry point."""

from __future__ import annotations

import argparse
import logging
import os
import sys
import webbrowser
from logging.handlers import RotatingFileHandler

from .config import default_data_dir
from .version import __version__

_LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


def _setup_logging(data_dir) -> None:
    logs = data_dir / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    handler = RotatingFileHandler(logs / "amm.log", maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    handler.setFormatter(fmt)
    root.addHandler(handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="am",
        description=(
            "Atomic Mail Manager - local dashboard for managing multiple @atomicmail.io accounts "
            "with an isolated, encrypted browser session per account. Default address: http://127.0.0.1:8000"
        ),
    )
    parser.add_argument("--version", action="version", version=f"Atomic Mail Manager {__version__}")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default 127.0.0.1, localhost only)")
    parser.add_argument("--port", type=int, default=8000, help="Port (default 8000)")
    parser.add_argument("--data-dir", default=None, help="Runtime data directory (default: per-user app data dir)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the dashboard in the default browser")
    parser.add_argument("--reload", action="store_true", help="Auto-reload on code changes (development)")
    args = parser.parse_args(argv)

    if args.host not in _LOCAL_HOSTS:
        print(
            f"Warning: binding to {args.host} exposes the dashboard beyond localhost. "
            "AMM is designed for localhost-only use.",
            file=sys.stderr,
        )

    data_dir = default_data_dir()
    if args.data_dir:
        os.environ["AMM_DATA_DIR"] = str(args.data_dir)
        data_dir = default_data_dir()
    _setup_logging(data_dir)

    import uvicorn

    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{args.port}"
    print(f"Atomic Mail Manager {__version__} - {url}  (data: {data_dir})")
    if not args.no_browser:
        import threading

        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    if args.reload:
        # uvicorn's "auto" loop picks SelectorEventLoop on Windows whenever reload is on (reload counts as
        # a subprocess), and SelectorEventLoop cannot spawn Playwright's driver process ->
        # NotImplementedError on the first "Open mailbox". Pass the Proactor factory explicitly instead.
        uvicorn.run(
            "app.main:app_factory",
            factory=True,
            host=args.host,
            port=args.port,
            reload=True,
            log_level="info",
            loop="app.winloop:proactor_loop_factory",
        )
    else:
        from .main import create_app

        uvicorn.run(create_app(data_dir=data_dir), host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
