#!/usr/bin/env python3
#
# tests/broker_security_contracts/test_staging_resolution.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Descriptor path boundaries not covered by the owner's staged-generation scenarios."""

import ctypes
import errno
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from jfm_broker.fsutil import UnsafePathError, open_beneath, open_trusted_dir, read_file


class StagingResolutionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="jfm-staging-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.anchor = self.root / "anchor"
        self.anchor.mkdir(mode=0o700)
        self.descriptor = os.open(self.anchor, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.descriptor)
        self.sentinel = self.root / "outside"
        self.sentinel.write_bytes(b"must-not-be-read")

    def test_dotdot_resolution_never_leaves_staging(self):
        with self.assertRaises(OSError):
            open_beneath(self.descriptor, "../outside", os.O_RDONLY)
        self.assertEqual(self.sentinel.read_bytes(), b"must-not-be-read")

    def test_absolute_path_is_not_a_relative_artifact(self):
        with self.assertRaises(OSError):
            open_beneath(self.descriptor, str(self.sentinel), os.O_RDONLY)

    def test_intermediate_symlink_is_not_traversed(self):
        (self.anchor / "link").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            read_file(self.descriptor, "link/outside", os.getuid(), 1024)

    def test_proc_descriptor_magic_link_is_not_followed(self):
        (self.anchor / "link").symlink_to(f"/proc/self/fd/{self.descriptor}", target_is_directory=True)
        with self.assertRaises(OSError):
            open_beneath(self.descriptor, "link", os.O_RDONLY | os.O_DIRECTORY)

    def test_openat2_failure_has_no_unsafe_open_fallback(self):
        path = self.anchor / "file"
        path.write_bytes(b"safe")
        with (
            # An unknown syscall number makes the kernel answer ENOSYS, as without openat2.
            patch("jfm_broker.fsutil._SYS_OPENAT2", 100_000),
            self.assertRaises(OSError) as caught,
        ):
            read_file(self.descriptor, "file", os.getuid(), 1024)
        self.assertEqual(caught.exception.errno, errno.ENOSYS)

    def test_preopened_directory_is_not_redirected_by_path_replacement(self):
        old = self.root / "old-anchor"
        self.anchor.rename(old)
        self.anchor.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(FileNotFoundError):
            read_file(self.descriptor, "outside", os.getuid(), 1024)

    def test_growth_after_stat_is_still_bounded(self):
        path = self.anchor / "file"
        path.write_bytes(b"four")
        path.chmod(0o600)
        # Simulate a writer extending an already-stat'ed file while the descriptor is read.
        with patch("jfm_broker.fsutil.os.read", side_effect=[b"five!", b""]), self.assertRaises(UnsafePathError):
            read_file(self.descriptor, "file", os.getuid(), 4)

    def test_group_writable_intermediate_directory_is_rejected(self):
        parent = self.anchor / "parent"
        parent.mkdir(mode=0o700)
        (parent / "child").mkdir(mode=0o700)
        parent.chmod(0o770)
        with self.assertRaises(UnsafePathError):
            open_trusted_dir(self.anchor, "parent/child", os.getuid())

    def test_nul_path_is_rejected_before_the_native_syscall(self):
        with patch("jfm_broker.fsutil._libc.syscall") as syscall, self.assertRaises(UnsafePathError):
            open_beneath(self.descriptor, "file\x00hidden", os.O_RDONLY)
        syscall.assert_not_called()

    def test_interrupted_openat2_retries_without_unsafe_fallback(self):
        real = ctypes.CDLL(None, use_errno=True).syscall
        attempts = 0

        def interrupted(*args):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                ctypes.set_errno(errno.EINTR)
                return -1
            return real(*args)

        (self.anchor / "file").write_bytes(b"retained")
        with patch("jfm_broker.fsutil._libc.syscall", side_effect=interrupted):
            descriptor = open_beneath(self.descriptor, "file", os.O_RDONLY)
            try:
                self.assertEqual(os.read(descriptor, 64), b"retained")
            finally:
                os.close(descriptor)
        self.assertEqual(attempts, 2)

    def test_persistent_interruption_stays_bounded_and_never_falls_back(self):
        def interrupted(*_args):
            ctypes.set_errno(errno.EINTR)
            return -1

        with (
            patch("jfm_broker.fsutil._libc.syscall", side_effect=interrupted) as syscall,
            self.assertRaises(OSError) as caught,
        ):
            open_beneath(self.descriptor, "file", os.O_RDONLY)
        self.assertEqual(caught.exception.errno, errno.EINTR)
        self.assertEqual(syscall.call_count, 8)


if __name__ == "__main__":
    unittest.main()
