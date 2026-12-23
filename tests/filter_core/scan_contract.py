#!/usr/bin/env python3
#
# tests/filter_core/scan_contract.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Executable reference of the /checkv2 rule the SMTP side applies before acceptance.

JFM_BAYES_BACKEND_OK proves that the store answered this scan's Bayes query, not that Bayes scored.
"""

from http import HTTPStatus

DNS_FAILURES = frozenset({"R_SPF_DNSFAIL", "R_DKIM_TEMPFAIL", "DMARC_DNSFAIL", "ARC_DNSFAIL"})
ACCEPT_ACTIONS = frozenset({"no action", "add header", "rewrite subject", "greylist"})


def decide(status: int, reply: object) -> str:
    """Return accept, reject (5xx) or defer (451)."""
    if (
        status != HTTPStatus.OK
        or not isinstance(reply, dict)
        or reply.get("error")
        or reply.get("is_skipped") is not False
    ):
        return "defer"
    symbols, action = reply.get("symbols"), reply.get("action")
    if not isinstance(symbols, dict) or not symbols:
        return "defer"
    # R_SPF_FAIL is a verdict; every other _FAIL symbol (scanner, DNS list) means the check did not run.
    if any(name in DNS_FAILURES or (name.endswith("_FAIL") and name != "R_SPF_FAIL") for name in symbols):
        return "defer"
    if action == "reject":
        return "reject"
    return "accept" if action in ACCEPT_ACTIONS and "JFM_BAYES_BACKEND_OK" in symbols else "defer"
