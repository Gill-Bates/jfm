#!/usr/bin/env python3
#
# run.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Start the real manager locally without the broker, mail engines or Docker."""

import argparse
from collections.abc import Sequence
from pathlib import Path

import uvicorn

from app.manager.app import create_app
from app.manager.settings import Settings

ROOT = Path(__file__).resolve().parent
MAX_PORT = 65535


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
        default=ROOT / ".local" / "manager" / "management.sqlite",
        help="Local SQLite database (default: .local/manager/management.sqlite beside run.py).",
    )
    parser.add_argument(
        "--log-level", choices=("critical", "error", "warning", "info", "debug", "trace"), default="info"
    )
    args = parser.parse_args(argv)
    if not 0 <= args.port <= MAX_PORT:
        parser.error("--port must be between 0 and 65535.")

    database = args.database.expanduser().resolve()
    database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    uvicorn.run(
        # Fixed for development; with port 0 the address is unknown and the stored one applies.
        create_app(database, Settings.parse(f"http://127.0.0.1:{args.port}") if args.port else None),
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
