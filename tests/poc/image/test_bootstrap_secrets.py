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


CREDENTIALS = (
    "rspamd/redis.conf",
    "rspamd/controller.conf",
    "filter/valkey-password",
    "filter/controller-password",
    "filter/enable-password",
    "backup/valkey-password",
)


def initialize(tmp_path):
    source = START.read_text().removesuffix('main "$@"\n')
    source = source.replace("readonly STATE=/var/lib/jfm", f"readonly STATE={shlex.quote(str(tmp_path))}")
    source += """
random_secret() { echo generated >> "$STATE/calls"; printf '%064d' 1; }
write_secret() { echo published >> "$STATE/calls"; cat > "$2"; }
create_secrets
"""
    return subprocess.run(["/usr/bin/bash", "-s"], input=source, text=True, capture_output=True, check=False, timeout=5)


@pytest.mark.parametrize("acl", [False, True])
@pytest.mark.parametrize("credential", CREDENTIALS)
def test_missing_acl_never_rotates_retained_credentials(tmp_path, acl, credential):
    for directory in ("valkey", "rspamd", "filter", "backup"):
        (tmp_path / "secrets" / directory).mkdir(parents=True)
    if acl:
        (tmp_path / "secrets/valkey/users.acl").touch()
    retained = tmp_path / "secrets" / credential
    retained.write_text("synthetic-retained-credential")
    retained.chmod(0o400)
    before = retained.stat()
    result = initialize(tmp_path)
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("Restore the complete matching secret set", result.stderr)
    check.assertFalse((tmp_path / "calls").exists())
    check.assertEqual(retained.read_text(), "synthetic-retained-credential")
    after = retained.stat()
    check.assertEqual(
        (after.st_ino, after.st_mode, after.st_uid, after.st_gid),
        (before.st_ino, before.st_mode, before.st_uid, before.st_gid),
    )


@pytest.mark.parametrize("artifact", ["symlink", "fifo", "directory"])
def test_incomplete_secret_artifacts_are_refused_without_following_or_opening(tmp_path, artifact):
    for directory in ("valkey", "rspamd", "filter", "backup"):
        (tmp_path / "secrets" / directory).mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.write_text("synthetic-external-value")
    target = tmp_path / "secrets/filter/valkey-password"
    if artifact == "symlink":
        target.symlink_to(outside)
    elif artifact == "fifo":
        os.mkfifo(target)
    else:
        target.mkdir()
    before = target.lstat()
    result = initialize(tmp_path)
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("Restore the complete matching secret set", result.stderr)
    check.assertFalse((tmp_path / "calls").exists())
    check.assertEqual(target.lstat().st_ino, before.st_ino)
    check.assertEqual(outside.read_text(), "synthetic-external-value")


@pytest.mark.parametrize("artifact", ["symlink", "fifo", "directory"])
def test_nonregular_acl_is_refused_before_secret_generation(tmp_path, artifact):
    (tmp_path / "secrets/valkey").mkdir(parents=True)
    target = tmp_path / "secrets/valkey/users.acl"
    if artifact == "symlink":
        target.symlink_to(tmp_path / "missing")
    elif artifact == "fifo":
        os.mkfifo(target)
    else:
        target.mkdir()
    before = target.lstat()
    result = initialize(tmp_path)
    check.assertNotEqual(result.returncode, 0)
    check.assertIn("ACL", result.stderr)
    check.assertFalse((tmp_path / "calls").exists())
    check.assertEqual(target.lstat().st_ino, before.st_ino)


def test_empty_secret_set_initializes_and_a_completed_set_is_reused(tmp_path):
    for directory in ("valkey", "rspamd", "filter", "backup"):
        (tmp_path / "secrets" / directory).mkdir(parents=True)
    result = initialize(tmp_path)
    check.assertEqual(result.returncode, 0, result.stderr)
    check.assertEqual((tmp_path / "calls").read_text().splitlines().count("published"), 7)
    before = {path: path.read_bytes() for path in (tmp_path / "secrets").rglob("*") if path.is_file()}
    (tmp_path / "calls").unlink()
    result = initialize(tmp_path)
    check.assertEqual(result.returncode, 0, result.stderr)
    check.assertFalse((tmp_path / "calls").exists())
    check.assertEqual({path: path.read_bytes() for path in before}, before)
