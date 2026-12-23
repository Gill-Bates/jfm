#!/usr/bin/env python3
#
# tests/poc/image/test_bootstrap_secrets.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Atomic secret publication never exposes a partial ACL commit marker."""

import os
import pwd
import shlex
import subprocess
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
START = ROOT / "docker/rootfs/usr/local/sbin/jfm-start"
check = unittest.TestCase()


def write(tmp_path, *, fail=False):
    source = START.read_text().removesuffix('main "$@"\n')
    owner = pwd.getpwuid(os.getuid()).pw_name
    path = tmp_path / "users.acl"
    if fail:
        source += "\nmv() { return 1; }\n"
    source += f"\nwrite_secret {shlex.quote(owner)} {shlex.quote(str(path))} <<'EOF'\nsynthetic-ACL\nEOF\n"
    return subprocess.run(["/usr/bin/bash", "-s"], input=source, text=True, capture_output=True, check=False, timeout=5)


def test_secret_publication_is_private_and_complete(tmp_path):
    result = write(tmp_path)
    check.assertEqual(result.returncode, 0, result.stderr)
    path = tmp_path / "users.acl"
    check.assertEqual(path.read_text(), "synthetic-ACL\n")
    check.assertEqual(path.stat().st_mode & 0o777, 0o400)
    check.assertEqual(path.stat().st_uid, os.getuid())
    check.assertEqual(sorted(p.name for p in tmp_path.iterdir()), ["users.acl"])


@pytest.mark.parametrize("existing", [False, True])
def test_failed_publication_preserves_target_and_cleans_temporary(tmp_path, existing):
    target = tmp_path / "users.acl"
    if existing:
        target.write_text("previous-valid")
    result = write(tmp_path, fail=True)
    check.assertNotEqual(result.returncode, 0)
    check.assertEqual(list(tmp_path.glob(".secret.*")), [])
    if existing:
        check.assertEqual(target.read_text(), "previous-valid")
    else:
        check.assertFalse(target.exists())


def test_secret_symlink_is_rejected_without_modifying_target(tmp_path):
    outside = tmp_path / "outside"
    outside.write_text("must-not-change")
    (tmp_path / "users.acl").symlink_to(outside)
    result = write(tmp_path)
    check.assertNotEqual(result.returncode, 0)
    check.assertEqual(outside.read_text(), "must-not-change")
