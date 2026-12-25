#!/usr/bin/env python3
#
# tests/filter_core/test_scan_contract.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""A partial/error scan must not masquerade as a complete Bayes observation."""

import unittest
from unittest import TestCase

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


def block_lists(configured=2, answered=2, failed=0):
    return {"options": [f"configured={configured}", f"answered={answered}", f"failed={failed}"]}


def scan_reply(action="no action", *names, lists=None):
    return {
        "is_skipped": False,
        "action": action,
        "symbols": {name: {} for name in ("MIME_GOOD", "JFM_BAYES_BACKEND_OK", *names)}
        | {"JFM_DNSBL_STATUS": block_lists() if lists is None else lists},
    }


def test_one_failed_block_list_is_tolerated():
    reply = scan_reply("no action", "JFM_BL_ONE_FAIL", lists=block_lists(answered=1, failed=1))
    check.assertEqual(decide(200, reply), "accept")


@pytest.mark.parametrize(
    "lists",
    [
        block_lists(answered=0, failed=2),
        block_lists(answered=1, failed=0),
        block_lists(configured=1, answered=1),
        block_lists(configured=0, answered=0),
        {},
        {"options": ["configured=2", "answered=2"]},
        {"options": ["configured=2", "answered=x", "failed=0"]},
    ],
)
def test_block_lists_without_a_usable_answer_defer(lists):
    check.assertEqual(decide(200, scan_reply(lists=lists)), "defer")


def test_a_missing_block_list_signal_defers():
    reply = scan_reply()
    del reply["symbols"]["JFM_DNSBL_STATUS"]
    check.assertEqual(decide(200, reply), "defer")


@pytest.mark.parametrize("action", ["no action", "reject"])
def test_all_failed_block_lists_defer_even_with_a_bayes_signal(action):
    reply = scan_reply(action, "JFM_BL_ONE_FAIL", "JFM_BL_TWO_FAIL", lists=block_lists(answered=0, failed=2))
    check.assertEqual(decide(200, reply), "defer")


@pytest.mark.parametrize("name", ["JFM_BL_one_FAIL", "JFM_BL__FAIL", "JFM_BL_ONE.bad_FAIL"])
def test_only_the_native_block_list_failure_symbol_shape_is_tolerated(name):
    check.assertEqual(decide(200, scan_reply("no action", name, lists=block_lists(answered=1, failed=1))), "defer")


@pytest.mark.parametrize(
    "name",
    [
        "R_SPF_DNSFAIL",
        "R_DKIM_TEMPFAIL",
        "DMARC_DNSFAIL",
        "ARC_DNSFAIL",
        "CLAM_VIRUS_FAIL",
        "RBL_X_FAIL",
    ],
)
def test_a_check_that_did_not_run_defers_even_a_reject(name):
    check.assertEqual(decide(200, scan_reply("no action", name)), "defer")
    check.assertEqual(decide(200, scan_reply("reject", name)), "defer")


@pytest.mark.parametrize("authenticated", [False, True])
@pytest.mark.parametrize("action", ["no action", "reject"])
def test_unexamined_lzma_zip_defers_even_with_finished_checks(authenticated, action):
    reply = scan_reply(action, "JFM_AV_ACTIVE", "JFM_AV_FINISHED", "JFM_ZIP_SCAN_FAIL")
    reply["symbols"]["JFM_ZIP_SCAN_FAIL"] = {"options": ["zip_method_not_examined"]}
    check.assertEqual(decide(200, reply, authenticated=authenticated), "defer")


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
        (200, scan_reply("greylist")),
        (200, scan_reply("unknown")),
    ],
)
def test_incomplete_or_unknown_replies_defer(status, reply):
    check.assertEqual(decide(status, reply), "defer")


def test_verdicts_are_not_mistaken_for_failures():
    check.assertEqual(decide(200, scan_reply("add header", "R_SPF_FAIL")), "accept")
    check.assertEqual(decide(200, scan_reply("reject", "CLAM_VIRUS")), "reject")


def test_a_clean_reply_without_the_backend_signal_defers():
    reply = scan_reply()
    del reply["symbols"]["JFM_BAYES_BACKEND_OK"]
    check.assertEqual(decide(200, reply), "defer")


def test_a_signed_in_sender_needs_no_block_list_status_and_nothing_else_is_relaxed():
    reply = {"is_skipped": False, "action": "no action", "symbols": {"JFM_BAYES_BACKEND_OK": {}}}
    check = TestCase()
    check.assertEqual(decide(200, reply), "defer")
    check.assertEqual(decide(200, reply, authenticated=True), "accept")
    failed = reply | {"symbols": reply["symbols"] | {"CLAM_VIRUS_FAIL": {}}}
    check.assertEqual(decide(200, failed, authenticated=True), "defer")


def test_an_antivirus_scan_that_did_not_finish_defers_a_signed_in_sender():
    symbols = {"JFM_BAYES_BACKEND_OK": {}, "JFM_AV_ACTIVE": {}}
    reply = {"is_skipped": False, "action": "no action", "symbols": symbols}
    check = TestCase()
    check.assertEqual(decide(200, reply, authenticated=True), "defer")
    check.assertEqual(decide(200, reply | {"symbols": symbols | {"JFM_AV_FINISHED": {}}}, authenticated=True), "accept")


def test_an_unfinished_antivirus_scan_defers_port_25_but_never_overturns_a_reject():
    check.assertEqual(decide(200, scan_reply("no action", "JFM_AV_ACTIVE")), "defer")
    check.assertEqual(decide(200, scan_reply("no action", "JFM_AV_ACTIVE", "JFM_AV_FINISHED")), "accept")
    check.assertEqual(decide(200, scan_reply("reject", "JFM_AV_ACTIVE")), "reject")
