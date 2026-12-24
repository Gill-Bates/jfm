#!/usr/bin/env python3
#
# app/manager/admin_cli.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Operator-only recovery of administrator access; never reachable over HTTP."""

import argparse
import getpass
import os
import pwd
import stat
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from app.broker.errors import Status
from app.manager.auth_store import AuthStore, RecoveryIncompleteError
from app.manager.broker import BrokerClient, BrokerUnavailableError
from app.manager.database import DATABASE, close_store, open_store
from app.manager.passwords import acceptable_name, acceptable_password, new_hasher


def drop_to_owner(directory: Path) -> None:
    """Root-owned database side files would lock the manager out of its own database."""
    if os.geteuid() != 0:
        return
    owner = directory.lstat()
    if not stat.S_ISDIR(owner.st_mode) or owner.st_uid == 0:
        sys.exit("Refused: the database directory must be a directory owned by the manager user.")
    try:
        user = pwd.getpwuid(owner.st_uid).pw_name
    except KeyError:
        sys.exit("Refused: the owner of the database directory is not a known user.")
    os.setgroups(os.getgrouplist(user, owner.st_gid))
    os.setgid(owner.st_gid)
    os.setuid(owner.st_uid)


def installation_is_claimed() -> bool:
    try:
        reply = BrokerClient().ownership()
    except BrokerUnavailableError:
        return False
    return reply.status == Status.SUCCEEDED and reply.result.get("claim") == "claimed"


def read_password() -> str:
    if sys.stdin.isatty():
        first = getpass.getpass("New password: ")
        if getpass.getpass("Repeat password: ") != first:
            sys.exit("The passwords differ; nothing was changed.")
        return first
    line = sys.stdin.readline()
    # A carriage return belongs to the password unless it is part of the line ending.
    return line[:-1].removesuffix("\r") if line.endswith("\n") else line


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="Sets the password of the named administrator, creating it if missing, and revokes all sessions. "
        "The password is read from the terminal or from the first line of standard input.",
    )
    parser.add_argument("command", choices=("recover",))
    parser.add_argument("--name", required=True, help="Administrator name.")
    parser.add_argument("--database", type=Path, default=DATABASE, help="Management database.")
    args = parser.parse_args(argv)
    name = args.name.lower()
    if not acceptable_name(name):
        parser.error("The name must be 3 to 64 characters of a-z, 0-9 and . _ @ -")
    drop_to_owner(args.database.parent)
    os.umask(0o077)
    if not installation_is_claimed():
        parser.exit(
            1,
            "Refused: the installation is not claimed, or the broker is unreachable. While it is unclaimed, "
            "complete the claim (POST /api/v1/auth/claim) with a token from claim_cli.py issue.\n",
        )
    password = read_password()
    if not acceptable_password(password, name):
        parser.exit(1, "The password must have 12 to 128 characters and differ from the name.\n")
    password_hash = new_hasher().hash(password)
    store = open_store(args.database)
    try:
        others = AuthStore(store, args.database.parent).recover(name, password_hash, now=int(time.time()))
    except RecoveryIncompleteError:
        parser.exit(
            1,
            "The new password is set and all sessions are revoked, but a later step failed. "
            "Fix its cause, for example a full disk, and run recover again.\n",
        )
    finally:
        close_store(store)
    sys.stdout.write("Administrator access restored; all sessions are revoked.\n")
    if others:
        sys.stdout.write(f"Passwords of these other administrators remain valid: {', '.join(others)}\n")


if __name__ == "__main__":
    main()
