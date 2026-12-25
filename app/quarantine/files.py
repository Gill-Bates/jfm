#!/usr/bin/env python3
#
# app/quarantine/files.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import ctypes
import errno
import fcntl
import os
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from .models import Code, StoreError, identifier

FLAGS = os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
FILE_MODE = 0o600
DIRECTORY_MODE = 0o700
# asm-generic/fcntl.h; this Python build omits the Linux OFD command names.
OFD_SETLK = 37
INTENT_START = 257
WRITER_SLOTS = 256


class RecordLock(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_short),
        ("whence", ctypes.c_short),
        ("start", ctypes.c_longlong),
        ("length", ctypes.c_longlong),
        ("pid", ctypes.c_int),
    ]


def record_lock(descriptor: int, kind: int, start: int, length: int = 1) -> bool:
    # Linux OFD locks belong to this open description, not all descriptors of a process.
    request = RecordLock(kind, os.SEEK_SET, start, length, 0)
    try:
        fcntl.fcntl(descriptor, OFD_SETLK, bytes(request))
    except OSError as error:
        if error.errno in (errno.EAGAIN, errno.EACCES):
            return False
        raise StoreError(Code.UNAVAILABLE) from None
    return True


def leaf_name(name: str) -> None:
    if not isinstance(name, str) or not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise StoreError(Code.INTEGRITY)


def check_file(descriptor: int) -> os.stat_result:
    info = os.fstat(descriptor)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != FILE_MODE
        or info.st_nlink != 1
    ):
        raise StoreError(Code.INTEGRITY)
    return info


class Files:
    def __init__(self, root: Path):
        if not root.is_absolute() or ".." in root.parts or root == Path("/"):
            raise StoreError(Code.INVALID)
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | FLAGS)
        try:
            for index, component in enumerate(root.parts[1:], start=1):
                if component in (".", ".."):
                    raise StoreError(Code.INVALID)
                try:
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=descriptor)
                except FileNotFoundError:
                    if index != len(root.parts) - 1:
                        raise
                    os.mkdir(component, 0o700, dir_fd=descriptor)
                    os.fsync(descriptor)
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=descriptor)
                os.close(descriptor)
                descriptor = child
                info = os.fstat(descriptor)
                sticky_root = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
                if info.st_uid not in (0, os.getuid()) or (info.st_mode & 0o022 and not sticky_root):
                    raise StoreError(Code.INTEGRITY)
            info = os.fstat(descriptor)
            if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != DIRECTORY_MODE:
                raise StoreError(Code.INTEGRITY)
            self.root = descriptor
            self.path = root
            self.readers = None
            self.objects = self.directory(self.root, "objects", create=True)
            try:
                with self.leaf(self.root, "store.lock", create=True) as lock:
                    self.lock_identity = (os.fstat(lock).st_dev, os.fstat(lock).st_ino)
            except BaseException:
                os.close(self.objects)
                raise
            descriptor = -1
        finally:
            if descriptor >= 0:
                os.close(descriptor)

    def directory(self, parent: int, name: str, *, create: bool = False) -> int:
        identifier(name)
        if create:
            try:
                os.mkdir(name, 0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                pass
        descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | FLAGS, dir_fd=parent)
        try:
            info = os.fstat(descriptor)
            invalid = (
                info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != DIRECTORY_MODE
                or info.st_dev != os.fstat(parent).st_dev
            )
        except BaseException:
            os.close(descriptor)
            raise
        if invalid:
            os.close(descriptor)
            raise StoreError(Code.INTEGRITY)
        return descriptor

    @contextmanager
    def leaf(self, parent: int, name: str, *, create: bool = False):
        leaf_name(name)
        flags = FLAGS | (os.O_RDWR if create else os.O_RDONLY)
        if create:
            try:
                descriptor = os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
            except FileExistsError:
                descriptor = os.open(name, flags, dir_fd=parent)
            else:
                try:
                    os.fsync(parent)
                except BaseException:
                    os.close(descriptor)
                    raise
        else:
            descriptor = os.open(name, flags, dir_fd=parent)
        try:
            info = check_file(descriptor)
            if info.st_dev != os.fstat(parent).st_dev:
                raise StoreError(Code.INTEGRITY)
            yield descriptor
        finally:
            os.close(descriptor)

    def lock(self, *, shared: bool, seconds: float) -> int:
        descriptor = os.open("store.lock", os.O_RDWR | FLAGS, dir_fd=self.root)
        try:
            info = check_file(descriptor)
            self.require_lock(info)
            deadline = time.monotonic() + seconds
            if not shared or self.readers is not None:
                self._admit(descriptor, shared=shared, deadline=deadline)
            while True:
                try:
                    fcntl.flock(descriptor, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise StoreError(Code.BUSY) from None
                    time.sleep(0.005)
                else:
                    break
            if shared and self.readers is not None:
                record_lock(descriptor, fcntl.F_UNLCK, INTENT_START, WRITER_SLOTS)
                record_lock(descriptor, fcntl.F_UNLCK, 0)
        except BaseException:
            os.close(descriptor)
            raise
        else:
            return descriptor

    def configure_admission(self, readers: int, seconds: float) -> None:
        descriptor = self.lock(shared=False, seconds=seconds)
        try:
            self.validate_database()
            expected = f"quarantine-admission-v2:{readers}\n".encode("ascii")
            stored = os.pread(descriptor, 65, 0)
            if stored and stored != expected:
                raise StoreError(Code.CONFLICT)
            if not stored:
                if os.pwrite(descriptor, expected, 0) != len(expected):
                    raise StoreError(Code.UNAVAILABLE)
                os.fsync(descriptor)
            self.readers = readers
        finally:
            os.close(descriptor)

    def _admit(self, descriptor: int, *, shared: bool, deadline: float) -> None:
        if shared:
            if not record_lock(descriptor, fcntl.F_RDLCK, INTENT_START, WRITER_SLOTS):
                raise StoreError(Code.BUSY)
        else:
            # A private intent slot fences new readers before this writer first attempts the gate.
            self._writer_intent(descriptor, deadline)
        gate_kind = fcntl.F_RDLCK if shared else fcntl.F_WRLCK
        while not record_lock(descriptor, gate_kind, 0):
            if shared or time.monotonic() >= deadline:
                raise StoreError(Code.BUSY)
            time.sleep(0.005)
        if shared:
            for slot in range(1, self.readers + 1):
                if record_lock(descriptor, fcntl.F_WRLCK, slot):
                    break
            else:
                raise StoreError(Code.BUSY)

    @staticmethod
    def _writer_intent(descriptor: int, deadline: float) -> None:
        while True:
            for intent in range(INTENT_START, INTENT_START + WRITER_SLOTS):
                if record_lock(descriptor, fcntl.F_WRLCK, intent):
                    return
            if time.monotonic() >= deadline:
                raise StoreError(Code.BUSY)
            time.sleep(0.005)

    def require_lock(self, info: os.stat_result) -> None:
        if (info.st_dev, info.st_ino) != self.lock_identity:
            raise StoreError(Code.INTEGRITY)

    @staticmethod
    def names(descriptor: int, limit: int) -> tuple[str, ...]:
        names = []
        with os.scandir(descriptor) as entries:
            for entry in entries:
                names.append(entry.name)
                if len(names) > limit:
                    raise StoreError(Code.LIMIT)
        return tuple(names)

    def validate_database(self) -> None:
        allowed = {"objects", "store.lock", "metadata.sqlite", "metadata.sqlite-wal", "metadata.sqlite-shm"}
        if set(self.names(self.root, len(allowed))) - allowed:
            raise StoreError(Code.RECOVERY)
        for name in ("metadata.sqlite", "metadata.sqlite-wal", "metadata.sqlite-shm"):
            try:
                with self.leaf(self.root, name):
                    pass
            except FileNotFoundError:
                continue

    def close(self) -> None:
        os.close(self.objects)
        os.close(self.root)
