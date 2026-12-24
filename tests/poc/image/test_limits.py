#!/usr/bin/env python3
#
# tests/poc/image/test_limits.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The memory limit files jfm-start writes for the public SMTP listener and the settings page."""

import shlex
import stat
import subprocess
import sys
import unittest
from pathlib import Path

import pytest

START = Path(__file__).resolve().parents[3] / "docker/rootfs/usr/local/sbin/jfm-start"
GIB = 1024**3
MIB = 1024**2
check = unittest.TestCase()


def write_limits(tmp_path, memory_max, host_bytes=64 * GIB):
    if memory_max is not None:
        (tmp_path / "memory.max").write_text(f"{memory_max}\n")
    (tmp_path / "meminfo").write_text(f"MemTotal: {host_bytes // 1024} kB\nMemFree: 1 kB\n")
    paths = (tmp_path / "limits", tmp_path / "memory.max", tmp_path / "meminfo")
    source = START.read_text().removesuffix('main "$@"\n')
    source += f"\nwrite_limits {' '.join(shlex.quote(str(path)) for path in paths)}\n"
    result = subprocess.run(
        ["/usr/bin/bash", "-s"], input=source, text=True, capture_output=True, check=False, timeout=10
    )
    check.assertEqual(result.returncode, 0, result.stderr)
    sys.stdout.write(result.stdout)
    values = []
    for name in ("memory-budget-bytes", "max-message-bytes"):
        file = tmp_path / "limits" / name
        check.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o644)
        content = file.read_text()
        check.assertRegex(content, r"\A[0-9]+\n\Z")
        values.append(int(content))
    return values


@pytest.mark.parametrize(("limit", "budget_mib"), [(4 * GIB, 602), (8 * GIB, 2138)])
def test_limits_follow_the_container_limit(tmp_path, limit, budget_mib):
    budget, largest = write_limits(tmp_path, limit)
    check.assertEqual((budget, largest), (budget_mib * MIB, budget_mib * MIB // 22))
    # The default message size of 25 MiB stays offered on the smallest supported container.
    check.assertGreaterEqual(largest, 25 * MIB)


def test_without_a_container_limit_the_host_memory_counts(tmp_path):
    check.assertEqual(write_limits(tmp_path, "max", host_bytes=8 * GIB)[0], 2138 * MIB)


def test_a_host_too_small_gets_no_budget(tmp_path):
    check.assertEqual(write_limits(tmp_path, "max", host_bytes=2 * GIB), [0, MIB])


def test_a_missing_limit_file_counts_the_host_memory_and_is_named(tmp_path, capsys):
    check.assertEqual(write_limits(tmp_path, None, host_bytes=8 * GIB)[0], 2138 * MIB)
    check.assertEqual(capsys.readouterr().out.count(str(tmp_path / "memory.max")), 1)


@pytest.mark.parametrize("content", ["", "4G", "-1"])
def test_an_invalid_limit_stays_an_error(tmp_path, content):
    with pytest.raises(AssertionError, match=r"memory\.max"):
        write_limits(tmp_path, content)
