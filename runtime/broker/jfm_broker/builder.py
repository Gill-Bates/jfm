#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/builder.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""SQLite projection builder: a spawned process that drops to the build UID before it reads caller data."""

import json
import os
import sqlite3
import sys
from multiprocessing.connection import Connection

DUPLICATE_EXIT = 3


def build(engine: str, data: dict) -> bytes:
    database = sqlite3.connect(":memory:")
    try:
        if engine == "dovecot":
            database.execute(
                "CREATE TABLE users(address TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, mailbox_id TEXT NOT NULL"
                " UNIQUE, password_hash TEXT NOT NULL, quota_bytes INTEGER NOT NULL) STRICT"
            )
            database.executemany(
                "INSERT INTO users VALUES(:address, :tenant_id, :mailbox_id, :password_hash, :quota_bytes)",
                data["users"],
            )
        else:
            database.execute("CREATE TABLE domains(name TEXT PRIMARY KEY, tenant_id TEXT NOT NULL) STRICT")
            database.execute(
                "CREATE TABLE recipients(address TEXT NOT NULL, tenant_id TEXT NOT NULL, target TEXT NOT NULL,"
                " PRIMARY KEY(address, target)) STRICT"
            )
            database.execute("CREATE TABLE required_tls_domains(name TEXT PRIMARY KEY) STRICT")
            database.executemany("INSERT INTO domains VALUES(:name, :tenant_id)", data["domains"])
            database.executemany(
                "INSERT INTO recipients VALUES(?, ?, ?)",
                [(r["address"], r["tenant_id"], target) for r in data["recipients"] for target in r["targets"]],
            )
            database.executemany(
                "INSERT INTO required_tls_domains VALUES(?)", [(name,) for name in data["required_tls_domains"]]
            )
        database.commit()
        return database.serialize()
    finally:
        database.close()


def run(engine: str, build_uid: int | None, channel: Connection) -> None:
    """Child process: drop privileges, then receive JSON and send the database bytes."""
    if build_uid is not None:
        os.setgroups([])
        os.setgid(build_uid)
        os.setuid(build_uid)
    try:
        output = build(engine, json.loads(channel.recv_bytes()))
    except sqlite3.IntegrityError:
        sys.exit(DUPLICATE_EXIT)
    channel.send_bytes(output)
