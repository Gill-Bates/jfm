#!/usr/bin/env python3
#
# tests/filter_core/race_probe.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Count scans of a trained tenant that carry the backend signal without a Bayes verdict."""

import collections
import http.client
import logging
import time
import unittest

from native_filter import SPAM, request

log = logging.getLogger("race_probe")
check = unittest.TestCase()


def main() -> None:
    counts: collections.Counter = collections.Counter()
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        try:
            status, reply = request("/checkv2", SPAM)
        except (OSError, http.client.HTTPException) as error:
            counts[f"transport={type(error).__name__}"] += 1
            continue
        check.assertEqual(status, http.client.OK, reply)
        check.assertIsInstance(reply, dict)
        names = reply.get("symbols", {})
        check.assertIsInstance(names, dict)
        signal, verdict = "JFM_BAYES_BACKEND_OK" in names, "BAYES_SPAM" in names
        counts[f"signal={int(signal)} bayes={int(verdict)}"] += 1
    log.info("RACE %s", dict(sorted(counts.items())))
    check.assertGreater(counts["signal=1 bayes=1"], 0, counts)
    check.assertEqual(counts["signal=1 bayes=0"], 0, counts)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
