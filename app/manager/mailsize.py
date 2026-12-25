#!/usr/bin/env python3
#
# app/manager/mailsize.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The installation-wide message size limit and the attachment size it carries."""

from pathlib import Path

from app.broker.projections import MAX_MESSAGE_BYTES

MIB = 1024 * 1024
DEFAULT_MESSAGE_BYTES = 25 * MIB
# The broker's projection schema refuses more.
# Written once at container start from the memory formula of the public listener.
CEILING_FILE = Path("/run/jfm/limits/max-message-bytes")
# Headers and text beside the attachment.
MARGIN_BYTES = MIB
# Base64 turns 57 bytes into a line of 76 characters plus CRLF.
LINE_BYTES, ENCODED_LINE_BYTES = 57, 78
MIN_ATTACHMENT_MB = 1


def ceiling(path: Path = CEILING_FILE) -> int:
    """The largest message size this container takes; the default while the file cannot be read."""
    try:
        text = path.read_text(encoding="ascii").strip()
    except OSError, UnicodeDecodeError:
        return DEFAULT_MESSAGE_BYTES
    if not text.isdecimal() or int(text) < 1:
        return DEFAULT_MESSAGE_BYTES
    return min(int(text), MAX_MESSAGE_BYTES)


def message_bytes(attachment_mb: int) -> int:
    lines = -(-attachment_mb * MIB // LINE_BYTES)
    return lines * ENCODED_LINE_BYTES + MARGIN_BYTES


def attachment_mb(message: int) -> int:
    """The largest whole attachment size a message of `message` bytes carries."""
    return max(0, message - MARGIN_BYTES) // ENCODED_LINE_BYTES * LINE_BYTES // MIB
