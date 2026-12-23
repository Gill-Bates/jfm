#!/usr/bin/env python3
#
# tests/filter_core/test_credentials.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Credential fault injection must change the intended identity on every supported input."""

import unittest

import pytest
from native_smtp import invalidate_rspamd_password


@pytest.mark.parametrize("first", ["0", "a", "f"])
def test_rspamd_fault_changes_verifier_without_changing_permissions(first: str) -> None:
    digest = first + "1" * 63
    line = f"user rspamd on #{digest} ~* &* +@read +@write\n"
    other = "user jfm-filter on #" + "2" * 64 + " ~* +ping\n"
    result = invalidate_rspamd_password(line + other)
    expected = ("0" if first != "0" else "1") + digest[1:]
    unittest.TestCase().assertEqual(result, line.replace(digest, expected) + other)


@pytest.mark.parametrize("acl", ["user rspamd off\n", ("user rspamd on #" + "a" * 64 + " ~*\n") * 2])
def test_rspamd_fault_refuses_missing_or_ambiguous_verifier(acl: str) -> None:
    with pytest.raises(AssertionError, match="Expected one"):
        invalidate_rspamd_password(acl)
