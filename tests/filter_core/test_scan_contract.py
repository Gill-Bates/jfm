#!/usr/bin/env python3
#
# tests/filter_core/test_scan_contract.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""A partial/error scan must not masquerade as a complete Bayes observation."""

import unittest

import pytest
from native_filter import required_bayes, symbols
from scan_contract import decide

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


def scan_reply(action="no action", *names):
    return {
        "is_skipped": False,
        "action": action,
        "symbols": {name: {} for name in ("MIME_GOOD", "JFM_BAYES_BACKEND_OK", *names)},
    }


@pytest.mark.parametrize(
    "name", ["R_SPF_DNSFAIL", "R_DKIM_TEMPFAIL", "DMARC_DNSFAIL", "ARC_DNSFAIL", "CLAM_VIRUS_FAIL", "RBL_X_FAIL"]
)
def test_a_check_that_did_not_run_defers_even_a_reject(name):
    check.assertEqual(decide(200, scan_reply("no action", name)), "defer")
    check.assertEqual(decide(200, scan_reply("reject", name)), "defer")


@pytest.mark.parametrize(
    ("status", "reply"),
    [
        (500, scan_reply()),
        (200, None),
        (200, {}),
        (200, scan_reply() | {"is_skipped": True}),
        (200, scan_reply() | {"error": "timeout"}),
        (200, scan_reply() | {"symbols": {}}),
        (200, scan_reply("soft reject")),
        (200, scan_reply("unknown")),
    ],
)
def test_incomplete_or_unknown_replies_defer(status, reply):
    check.assertEqual(decide(status, reply), "defer")


def test_verdicts_are_not_mistaken_for_failures():
    check.assertEqual(decide(200, scan_reply("add header", "R_SPF_FAIL")), "accept")
    check.assertEqual(decide(200, scan_reply("greylist")), "accept")
    check.assertEqual(decide(200, scan_reply("reject", "CLAM_VIRUS")), "reject")


def test_a_clean_reply_without_the_backend_signal_defers():
    reply = scan_reply()
    del reply["symbols"]["JFM_BAYES_BACKEND_OK"]
    check.assertEqual(decide(200, reply), "defer")
