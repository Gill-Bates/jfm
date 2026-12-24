#!/usr/bin/env python3
#
# app/broker/claim_cli.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Operator-only claim issuance and bootstrap; never an HTTP token endpoint."""

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.broker.errors import BrokerError
from app.broker.fsutil import UnsafePathError
from app.broker.ownership import Ownership, RepairRefusedError, initialize, repair


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("initialize", "issue", "repair"))
    parser.add_argument("--state-root", type=Path, default=Path("/var/lib/jfm"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("This operator command requires root.")
    try:
        if args.command == "initialize":
            initialize(args.state_root)
            return
        if args.command == "repair":
            token = repair(args.state_root)
            if token is None:
                sys.stderr.write("Restored the claim state as claimed; no token was issued.\n")
                return
            sys.stderr.write("WARNING: no claimed state was found. This installation is claimable again.\n")
        else:
            token = Ownership(args.state_root / "broker" / "ownership").issue()
    except RepairRefusedError as error:
        parser.exit(1, f"Claim repair refused: {': '.join(map(str, error.args))}.\n")
    except (OSError, UnsafePathError, ValueError, BrokerError) as error:
        parser.exit(1, f"Claim {args.command} refused ({type(error).__name__}).\n")
    sys.stdout.write(token + "\n")


if __name__ == "__main__":
    main()
