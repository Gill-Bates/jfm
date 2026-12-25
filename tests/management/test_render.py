#!/usr/bin/env python3
#
# tests/management/test_render.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Manager projections satisfy the broker's closed engine schemas."""

import json
from unittest import TestCase

from app.broker.projections import validate_data
from app.manager.render import State, render

check = TestCase()


def test_rspamd_defaults_render_as_valid_settings_without_signing_material():
    state = State(1, (("one", "domain", "example.test"),), (), ())
    rendered = render("rspamd", state)
    expected = {"signing": [], "add_header_score": 5, "reject_score": 15}
    check.assertEqual(json.loads(rendered.data), expected)
    check.assertEqual(validate_data("rspamd", "settings.json", rendered.data), expected)
    check.assertEqual(rendered.excluded, frozenset())
    check.assertEqual(rendered.absent, {})
    check.assertEqual(render("rspamd", state), rendered)
