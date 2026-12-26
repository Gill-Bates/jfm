#!/usr/bin/env python3
#
# tests/first_testrun/test_compose.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

from pathlib import Path
from unittest import TestCase

check = TestCase()


def test_closed_mail_ports_are_published_only_on_loopback():
    compose = (Path(__file__).resolve().parents[2] / "docker/compose.yaml").read_text()
    for port in (25, 587, 993):
        check.assertIn(f'      - "127.0.0.1:{port}:{port}"', compose)
    check.assertNotIn(":465", compose)
    check.assertNotIn("0.0.0.0:", compose)
