#!/usr/bin/env python3
#
# management/jfm_manager/app.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Process liveness only; installation ownership and administration are not implemented."""

from fastapi import FastAPI


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health/live")
    async def live() -> dict[str, str | bool]:
        return {"manager": "alive", "mail": "unknown", "production_ready": False}

    return app
