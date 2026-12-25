#!/usr/bin/env python3
#
# app/broker/process.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""One bounded child process that takes and returns bytes through pipes."""

import asyncio
import time


async def run(command: tuple[str, ...], data: bytes, deadline: float, files: tuple[int, ...] = ()) -> tuple[int, bytes]:
    """Run with an empty environment until the monotonic `deadline`; stderr is discarded."""
    process = None
    try:
        async with asyncio.timeout(max(deadline - time.monotonic(), 0.1)):
            process = await asyncio.create_subprocess_exec(
                *command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
                env={},
                cwd="/",
                pass_fds=files,
            )
            output, _ = await process.communicate(data)
    finally:
        if process is not None and process.returncode is None:
            process.kill()
            await process.communicate()
    return process.returncode, output
