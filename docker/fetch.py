#!/usr/bin/env python3
#
# docker/fetch.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Download the locked artifacts of one component and verify size and SHA-256."""

import hashlib
import http.client
import json
import os
import re
import sys
import tempfile
from enum import StrEnum
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

CHUNK_SIZE = 64 * 1024
MAX_REDIRECTS = 5
TIMEOUT_SECONDS = 300
CLI_ARGUMENTS = 4
REDIRECTS = {301, 302, 303, 307, 308}


class Failure(StrEnum):
    MISSING = "no locked artifact for this component and architecture"
    INVALID_LOCK = "invalid artifact URL, size or SHA-256 in the lock"
    INVALID_URL = "only HTTPS URLs without credentials or fragments are allowed"
    INVALID_NAME = "artifact URL must name one safe file"
    REDIRECT = "missing redirect location or too many redirects"
    HTTP_STATUS = "artifact server did not return HTTP 200"
    SIZE = "artifact size does not match the lock"
    DIGEST = "artifact SHA-256 does not match the lock"
    USAGE = "usage: fetch.py LOCK COMPONENT ARCH TARGET"
    IO = "artifact transfer or local file operation failed"


class FetchError(ValueError):
    """A build failure with a bounded message that never exposes URL credentials."""

    def __init__(self, reason: Failure) -> None:
        super().__init__(f"Artifact download failed: {reason}")


def https_url(url: str):
    if not isinstance(url, str) or not url.isascii() or any(c.isspace() or not c.isprintable() for c in url):
        raise FetchError(Failure.INVALID_URL)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as error:
        raise FetchError(Failure.INVALID_URL) from error
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or parts.password is not None:
        raise FetchError(Failure.INVALID_URL)
    if parts.fragment or port == 0:
        raise FetchError(Failure.INVALID_URL)
    return parts


def download(url: str, size: int, expected_digest: str, directory: Path) -> None:
    """Stream a locked artifact into a private temporary file, then publish verified bytes."""
    parts = https_url(url)
    name = unquote(parts.path.rsplit("/", 1)[-1])
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+~-]*", name):
        raise FetchError(Failure.INVALID_NAME)
    if type(size) is not int or size < 0 or not isinstance(expected_digest, str):
        raise FetchError(Failure.INVALID_LOCK)
    if not re.fullmatch(r"[0-9a-f]{64}", expected_digest):
        raise FetchError(Failure.INVALID_LOCK)
    for attempt in range(MAX_REDIRECTS + 1):
        parts = https_url(url)
        connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=TIMEOUT_SECONDS)
        try:
            path = parts.path or "/"
            if parts.query:
                path += f"?{parts.query}"
            connection.request("GET", path, headers={"User-Agent": "jfm-build"})
            response = connection.getresponse()
            if response.status in REDIRECTS:
                location = response.getheader("Location")
                if not location or attempt == MAX_REDIRECTS:
                    raise FetchError(Failure.REDIRECT)
                url = urljoin(url, location)
                continue
            if response.status != http.client.OK:
                raise FetchError(Failure.HTTP_STATUS)
            publish(response, size, expected_digest, directory, name)
            return
        finally:
            connection.close()


def publish(response: http.client.HTTPResponse, size: int, digest: str, directory: Path, name: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".download-", delete=False) as stream:
            temporary = Path(stream.name)
            checksum = hashlib.sha256()
            received = 0
            while chunk := response.read(min(CHUNK_SIZE, size - received + 1)):
                received += len(chunk)
                if received > size:
                    raise FetchError(Failure.SIZE)
                checksum.update(chunk)
                stream.write(chunk)
            if received != size:
                raise FetchError(Failure.SIZE)
            if checksum.hexdigest() != digest:
                raise FetchError(Failure.DIGEST)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.utime(stream.fileno(), ns=(0, 0))
            os.fsync(stream.fileno())
        temporary.replace(directory / name)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(lock_path: str, component: str, arch: str, target: str) -> None:
    lock = json.loads(Path(lock_path).read_text(encoding="utf-8"))
    entry = lock["engines"].get(component) or lock.get("runtime_tools", {}).get(component)
    if entry is None:
        raise FetchError(Failure.MISSING)
    artifacts = entry.get("artifacts")
    if not isinstance(artifacts, dict) or arch not in artifacts:
        raise FetchError(Failure.MISSING)
    item = artifacts[arch]
    download(item["url"], item["size"], item["sha256"], Path(target))


def cli(arguments: list[str]) -> int:
    if len(arguments) != CLI_ARGUMENTS:
        sys.stderr.write(f"ERROR: {FetchError(Failure.USAGE)}\n")
        return 1
    try:
        main(*arguments)
    except FetchError as error:
        sys.stderr.write(f"ERROR: {error}\n")
        return 1
    except ValueError, KeyError, TypeError:
        sys.stderr.write(f"ERROR: {FetchError(Failure.INVALID_LOCK)}\n")
        return 1
    except OSError, http.client.HTTPException:
        sys.stderr.write(f"ERROR: {FetchError(Failure.IO)}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
