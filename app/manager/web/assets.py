#!/usr/bin/env python3
#
# app/manager/web/assets.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""A fixed asset list read at start; each URL carries the content digest, so no request path reaches the disk."""

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

STATIC = Path(__file__).resolve().parents[1] / "static"
TYPES = {
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".woff2": "font/woff2",
}
CSS_URL = re.compile(r"url\(\./([^)]+)\)")


@dataclass(frozen=True)
class Asset:
    content: bytes
    media_type: str


def load_assets(root: Path = STATIC) -> tuple[dict[str, str], dict[str, Asset]]:
    """Return the URL per file name and the content per URL."""
    urls: dict[str, str] = {}
    assets: dict[str, Asset] = {}
    files = [path for path in root.rglob("*") if path.is_file() and path.suffix in TYPES]
    # Stylesheets last: they refer to other assets by their versioned URL.
    for path in sorted(files, key=lambda item: (item.suffix == ".css", item.as_posix())):
        name = path.relative_to(root).as_posix()
        content = path.read_bytes()
        if path.suffix == ".css":
            folder = path.parent.relative_to(root)
            content = CSS_URL.sub(
                lambda match, folder=folder: f"url({urls[(folder / match[1]).as_posix()]})", content.decode()
            ).encode()
        digest = hashlib.sha256(content).hexdigest()[:16]
        url = f"/assets/{digest}/{name}"
        urls[name] = url
        assets[url] = Asset(content, TYPES[path.suffix])
    return urls, assets
