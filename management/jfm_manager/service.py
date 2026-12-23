#!/usr/bin/env python3
#
# management/jfm_manager/service.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Independent manager lifecycle, on loopback without trusted proxy headers."""

import uvicorn

from .app import create_app


def main() -> None:
    uvicorn.run(
        create_app(),
        host="127.0.0.1",
        port=8080,
        proxy_headers=False,
        server_header=False,
        access_log=False,
        timeout_graceful_shutdown=10,
    )
