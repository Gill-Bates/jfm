#!/usr/bin/env python3
#
# app/broker/antivirus_fields.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Validators of the update source settings; what they accept is written into freshclam.conf."""

import re
from typing import Any

_HOST = r"(?=[a-z0-9.-]{1,253}(?![a-z0-9.-]))[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
_MIRROR = re.compile(rf"https://({_HOST})(?::([1-9][0-9]{{0,4}}))?(?:/[A-Za-z0-9._~-]+)*/?")
_PROXY_HOST = re.compile(_HOST)


_MAX_URL = 512
_MAX_PORT = 65535


def is_mirror(value: Any) -> bool:
    """One private https mirror; freshclam refuses a private mirror under clamav.net."""
    if not isinstance(value, str) or len(value) > _MAX_URL or not (match := _MIRROR.fullmatch(value)):
        return False
    host, port = match[1], int(match[2] or 443)
    return port <= _MAX_PORT and host != "clamav.net" and not host.endswith(".clamav.net")


def is_proxy_host(value: Any) -> bool:
    return isinstance(value, str) and _PROXY_HOST.fullmatch(value) is not None
