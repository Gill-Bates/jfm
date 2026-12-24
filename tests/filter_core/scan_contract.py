#!/usr/bin/env python3
#
# tests/filter_core/scan_contract.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Executable reference of the /checkv2 rule the SMTP side applies before acceptance.

JFM_BAYES_BACKEND_OK proves that the store answered this scan's Bayes query, not that Bayes scored.
"""

import re
from http import HTTPStatus

DNS_FAILURES = frozenset({"R_SPF_DNSFAIL", "R_DKIM_TEMPFAIL", "DMARC_DNSFAIL", "ARC_DNSFAIL"})
ACCEPT_ACTIONS = frozenset({"no action", "add header", "rewrite subject"})
BLOCK_LIST_FAILURE = re.compile(r"JFM_BL_[A-Z0-9_]+_FAIL")
MINIMUM_LISTS = 2


def block_lists_usable(symbols: dict) -> bool:
    """Require complete list accounting and at least one answered list; failed lists may remain."""
    status = symbols.get("JFM_DNSBL_STATUS")
    options = status.get("options") if isinstance(status, dict) else None
    count = {}
    for option in options if isinstance(options, list) else []:
        if match := re.fullmatch(r"([a-z]+)=([0-9]+)", str(option)):
            count[match[1]] = int(match[2])
    if not {"configured", "answered", "failed"} <= count.keys():
        return False
    return (
        count["configured"] >= MINIMUM_LISTS
        and count["answered"] >= 1
        and count["answered"] + count["failed"] == count["configured"]
    )


def decide(status: int, reply: object, *, authenticated: bool = False) -> str:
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
    # R_SPF_FAIL is a verdict; block-list failures use the aggregate status; other _FAIL symbols defer.
    if any(
        name in DNS_FAILURES
        or (name.endswith("_FAIL") and name != "R_SPF_FAIL" and not BLOCK_LIST_FAILURE.fullmatch(name))
        for name in symbols
    ) or not (authenticated or block_lists_usable(symbols)):
        return "defer"
    if action != "reject" and "JFM_AV_ACTIVE" in symbols and "JFM_AV_FINISHED" not in symbols:
        return "defer"
    if action == "reject":
        return "reject"
    return "accept" if action in ACCEPT_ACTIONS and "JFM_BAYES_BACKEND_OK" in symbols else "defer"
