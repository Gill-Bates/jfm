#
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
#
local_addrs = [];
# The internal resolver is the only upstream; the container resolv.conf is not used.
dns {
    nameserver = ["127.0.0.1:5335"];
    # This block replaces the vendor one, so its bounds are restated; an unanswered name ends within them.
    timeout = 1s;
    sockets = 16;
    retransmits = 5;
}
# The scanner sees the whole mail; a mail above this would pass unscanned as too large.
max_message = 100M;
# Above twice the antivirus timeout and below the 15 s the engine waits for the verdict.
task_timeout = 12s;
