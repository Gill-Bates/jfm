#!/usr/bin/env python3
#
# tests/test_tools.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The test wrapper and its budget script, run as processes."""

import asyncio
import os
import shutil
from pathlib import Path
from unittest import TestCase

check = TestCase()
ROOT = Path(__file__).resolve().parents[1]


async def stop_after_ready(command: tuple[str, ...], env: dict[str, str]) -> int:
    """SIGTERM the wrapper once its command runs; the output ends only when no child holds the pipe."""
    process = await asyncio.create_subprocess_exec(*command, env=env, stdout=asyncio.subprocess.PIPE)
    check.assertEqual(await asyncio.wait_for(process.stdout.readline(), 30), b"ready\n")
    process.terminate()
    await asyncio.wait_for(process.communicate(), 15)
    return process.returncode


def test_an_interrupted_wrapper_leaves_no_watchdog_sleep_behind(tmp_path):
    env = {name: value for name, value in os.environ.items() if name != "JFM_RUN_LIMITED"}
    env |= {"JFM_TEST_LOCK_DIR": str(tmp_path / "locks"), "JFM_TEST_CGROUP": "off", "JFM_TEST_LOAD_WAIT": "0"}
    command = (str(ROOT / "tools/run-limited.sh"), "sh", "-c", "trap 'exit 0' TERM; echo ready; sleep 30 & wait")
    check.assertEqual(asyncio.run(stop_after_ready(command, env)), 143)


async def output(*command: str) -> bytes:
    process = await asyncio.create_subprocess_exec(*command, stdout=asyncio.subprocess.PIPE)
    data, _ = await asyncio.wait_for(process.communicate(), 30)
    check.assertEqual(process.returncode, 0)
    return data


def test_the_budget_script_also_runs_through_a_symlink(tmp_path):
    link = tmp_path / "budget.mjs"
    link.symlink_to(ROOT / "tools/test-budget.mjs")
    check.assertIn(b"slots=", asyncio.run(output(shutil.which("node"), str(link))))
