#!/usr/bin/env python3
#
# app/quarantine/content.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import hashlib
import os
import threading
import time

from .models import CHUNK, Code, StoreError


class Content:
    """A checked original; its core-owned timer closes abandoned handles and their locks."""

    def __init__(self, descriptor: int, lock: int, deadline: float, finished, authorize=None):
        self._descriptor = descriptor
        self._lock = lock
        self._mutex = threading.Lock()
        now = time.monotonic()
        self._deadline = deadline
        self._finished = finished
        self._authorize = authorize
        self._timer = threading.Timer(max(0, self._deadline - now), self.close)
        self._timer.start()

    def verify(self, length: int, digest: str) -> None:
        calculated = hashlib.sha256()
        size = 0
        while data := self.read(CHUNK):
            calculated.update(data)
            size += len(data)
        if size != length or calculated.hexdigest() != digest:
            raise StoreError(Code.INTEGRITY)
        with self._mutex:
            self._require_live()
            os.lseek(self._descriptor, 0, os.SEEK_SET)

    def _require_live(self) -> None:
        if self._descriptor < 0 or time.monotonic() >= self._deadline:
            raise StoreError(Code.EXPIRED)
        if self._authorize is not None:
            self._authorize()

    def read(self, size: int = CHUNK) -> bytes:
        if type(size) is not int or not 0 < size <= CHUNK:
            raise StoreError(Code.INVALID)
        with self._mutex:
            self._require_live()
            data = os.read(self._descriptor, size)
            self._require_live()
            return data

    def close(self) -> None:
        with self._mutex:
            if self._descriptor < 0:
                return
            os.close(self._descriptor)
            os.close(self._lock)
            self._descriptor = -1
            self._timer.cancel()
        self._finished(self)

    def join(self) -> None:
        if threading.current_thread() is not self._timer:
            self._timer.join()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
        self.join()
