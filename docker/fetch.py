#!/usr/bin/env python3
#
# docker/fetch.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
"""Download the locked artifacts of one component and verify size and SHA-256."""

import hashlib
import json
import sys
import urllib.request
from pathlib import Path


def main(lock_path: str, component: str, arch: str, target: str) -> None:
    lock = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    entry = lock["engines"].get(component) or lock["runtime_tools"][component]
    artifacts = entry["artifacts"]
    selected = [artifacts[key] for key in (arch, "source", "any") if key in artifacts]
    if not selected:
        raise SystemExit(f"ERROR: no locked artifact for {component}/{arch}")
    directory = Path(target)
    directory.mkdir(parents=True, exist_ok=True)
    for item in selected:
        request = urllib.request.Request(item["url"], headers={"User-Agent": "jfm-build"})
        with urllib.request.urlopen(request, timeout=300) as response:
            data = response.read()
        digest = hashlib.sha256(data).hexdigest()
        if len(data) != item["size"] or digest != item["sha256"]:
            raise SystemExit(f"ERROR: {item['url']} does not match the lock ({len(data)} bytes, {digest})")
        name = item["url"].rsplit("/", 1)[1]
        (directory / name).write_bytes(data)
        print(f"verified {name} {digest}")


if __name__ == "__main__":
    main(*sys.argv[1:])
