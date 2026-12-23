# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0

"""A partial/error scan must not masquerade as a complete Bayes observation."""

import unittest

import pytest
from native_filter import required_bayes, symbols

check = unittest.TestCase()


@pytest.mark.parametrize(
    "reply", [{}, {"action": "no action"}, {"action": "no action", "symbols": {}, "error": "unavailable"}]
)
def test_incomplete_or_error_scan_is_rejected(reply):
    with pytest.raises(AssertionError):
        symbols(reply)


def test_bayes_observation_retains_native_symbol_identity():
    check.assertEqual(symbols({"action": "no action", "symbols": {"BAYES_HAM": {"score": -1}}}), {"BAYES_HAM"})


def test_structural_success_is_not_a_trained_bayes_verdict():
    check.assertEqual(symbols({"action": "no action", "symbols": {}}), set())
    with pytest.raises(AssertionError, match="unavailable"):
        required_bayes({"action": "no action", "symbols": {}}, "BAYES_SPAM")


def test_an_unrelated_symbol_cannot_replace_the_required_bayes_check():
    with pytest.raises(AssertionError, match="unavailable"):
        required_bayes({"action": "no action", "symbols": {"MIME_GOOD": {}}}, "BAYES_SPAM")


def test_required_bayes_retains_the_native_verdict():
    verdict = {"score": 5, "options": ["99.0%"]}
    check.assertEqual(required_bayes({"action": "reject", "symbols": {"BAYES_SPAM": verdict}}, "BAYES_SPAM"), verdict)
