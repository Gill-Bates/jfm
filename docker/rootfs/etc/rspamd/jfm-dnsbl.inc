# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
# Selection of the IP block lists (MP-ADR-025). None is selected: every inbound message gets 451 until
# two lists with different zones are declared here for the client's address family. One block per list,
# with exactly these three keys (name: a-z, 0-9, _; codes: the listing answers, everything else is a failure):
#
# lists {
#   example_one {
#     zone = "bl.example.test";
#     codes = ["127.0.0.2"];
#     ipv6 = true;   # false if the list publishes no IPv6 data
#   }
# }
