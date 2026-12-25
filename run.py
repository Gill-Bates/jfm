#!/usr/bin/env python3
#
# run.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Start the real manager locally, with a simulated broker instead of the mail engines and Docker."""

import argparse
import secrets
import sys
from collections.abc import Sequence
from contextlib import asynccontextmanager
from pathlib import Path

import uvicorn
from fastapi import FastAPI

from app.manager.app import create_app
from app.manager.settings import Settings

# Development only: the test double is not part of any image.
from tests.management.test_management_api import DkimBroker

ROOT = Path(__file__).resolve().parent
MAX_PORT = 65535


def simulate_broker(app: FastAPI) -> None:
    """Replace the absent broker once the manager has started, so the installation can be claimed."""
    started = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with started(app):
            broker = app.state.broker = DkimBroker()
            if app.state.auth.has_admin():
                broker.receipt = "claimed"
            else:
                broker.token = secrets.token_urlsafe(32)
                sys.stdout.write(f"Claim at /claim with the one-time token {broker.token}\n")
                sys.stdout.flush()
            yield

    app.router.lifespan_context = lifespan


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Run with uv run --no-sync python run.py. The manager binds only to 127.0.0.1.",
    )
    parser.add_argument(
        "--port", type=int, default=8000, help="Loopback HTTP port (default: 8000; 0 selects an available port)."
    )
    parser.add_argument(
        "--database",
        type=Path,
        default=ROOT / "data" / "manager" / "management.sqlite",
        help="SQLite database (default: data/manager/management.sqlite beside run.py).",
    )
    parser.add_argument(
        "--log-level", choices=("critical", "error", "warning", "info", "debug", "trace"), default="info"
    )
    args = parser.parse_args(argv)
    if not 0 <= args.port <= MAX_PORT:
        parser.error("--port must be between 0 and 65535.")

    database = args.database.expanduser().resolve()
    database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Fixed for development; with port 0 the address is unknown and the stored one applies.
    app = create_app(database, Settings.parse(f"http://127.0.0.1:{args.port}") if args.port else None)
    simulate_broker(app)
    uvicorn.run(
        app,
        host="127.0.0.1",
        port=args.port,
        proxy_headers=False,
        server_header=False,
        access_log=False,
        timeout_graceful_shutdown=10,
        log_level=args.log_level,
    )


if __name__ == "__main__":
    main()
