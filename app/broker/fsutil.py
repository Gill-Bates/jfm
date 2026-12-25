#!/usr/bin/env python3
#
# app/broker/fsutil.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Descriptor-based file access: openat2 for caller data, atomic durable writes for broker data."""

import ctypes
import errno
import os
import stat
from pathlib import Path

_SYS_OPENAT2 = 437  # same number on x86_64 and aarch64
_RESOLVE_NO_MAGICLINKS = 0x02
_RESOLVE_NO_SYMLINKS = 0x04
_RESOLVE_BENEATH = 0x08
_libc = ctypes.CDLL(None, use_errno=True)


class _OpenHow(ctypes.Structure):
    _fields_ = (("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64))


class UnsafePathError(Exception):
    """A path has an owner, mode, type or link count the broker does not accept."""


def open_beneath(directory: int, path: str, flags: int) -> int:
    if "\x00" in path:
        raise UnsafePathError
    how = _OpenHow(flags | os.O_CLOEXEC, 0, _RESOLVE_BENEATH | _RESOLVE_NO_SYMLINKS | _RESOLVE_NO_MAGICLINKS)
    for _ in range(8):
        result = _libc.syscall(
            ctypes.c_long(_SYS_OPENAT2),
            ctypes.c_int(directory),
            os.fsencode(path),
            ctypes.byref(how),
            ctypes.c_size_t(ctypes.sizeof(how)),
        )
        if result >= 0:
            return result
        error = ctypes.get_errno()
        if error not in (errno.EAGAIN, errno.EINTR):
            break
    raise OSError(error, os.strerror(error))


def _trusted(info: os.stat_result, uid: int) -> bool:
    return info.st_uid in (0, uid) and not info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)


def require_trusted(descriptor: int, uid: int) -> None:
    if not _trusted(os.fstat(descriptor), uid):
        raise UnsafePathError


def open_trusted_dir(anchor: Path, relative: str, uid: int) -> int:
    """Open `anchor/relative`, requiring every component to be owned by root or `uid` and private."""
    descriptor = os.open(anchor, os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in ("", *Path(relative).parts):
            if part:
                child = open_beneath(descriptor, part, os.O_PATH | os.O_DIRECTORY)
                os.close(descriptor)
                descriptor = child
            require_trusted(descriptor, uid)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def read_file(directory: int, name: str, uid: int, limit: int) -> bytes:
    """Copy one regular, single-link file of at most `limit` bytes into broker memory."""
    descriptor = open_beneath(directory, name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    try:
        return read_descriptor(descriptor, uid, limit)
    finally:
        os.close(descriptor)


def read_descriptor(descriptor: int, uid: int, limit: int) -> bytes:
    """Like `read_file`, for a file the caller opened and keeps."""
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not _trusted(info, uid):
        raise UnsafePathError
    if info.st_size > limit:
        raise UnsafePathError
    data = bytearray()
    while len(data) <= limit and (chunk := os.read(descriptor, limit + 1 - len(data))):
        data += chunk
    if len(data) > limit:
        raise UnsafePathError
    return bytes(data)


def fsync_dir(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_new(path: Path, data: bytes, mode: int, gid: int = -1) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fchown(descriptor, -1, gid)
        os.fchmod(descriptor, mode)
        os.fsync(descriptor)


def write_atomic(path: Path, data: bytes) -> None:
    """Replace a broker-owned file so that a kill leaves either the old or the new content."""
    temporary = path.with_name(f".{path.name}.tmp")
    temporary.unlink(missing_ok=True)
    try:
        write_new(temporary, data, 0o600)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    fsync_dir(path.parent)


def make_dir(path: Path, mode: int, gid: int = -1) -> None:
    path.mkdir(mode=mode, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise UnsafePathError
    os.chown(path, -1, gid)
    path.chmod(mode)
