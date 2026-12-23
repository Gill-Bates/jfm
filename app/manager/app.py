#!/usr/bin/env python3
#
# app/manager/app.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Independent manager persistence and liveness; administrative routes remain unavailable."""

import asyncio
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI

from .database import DATABASE, close_store, open_store


def create_app(database_path: Path = DATABASE) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store = await asyncio.to_thread(open_store, database_path)
        app.state.store = store
        try:
            yield
        finally:
            try:
                await asyncio.to_thread(close_store, store)
            finally:
                del app.state.store

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.get("/health/live")
    async def live() -> dict[str, str | bool]:
        return {"manager": "alive", "mail": "unknown", "production_ready": False}

    return app
