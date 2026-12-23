#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/builder.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""SQLite projection builder: started as the build UID, JSON on stdin, database bytes on stdout."""

import json
import resource
import sqlite3
import sys

DUPLICATE_EXIT = 3
LIMIT_EXIT = 4
MAX_DATABASE = 32 * 1024 * 1024
MAX_PAGES = MAX_DATABASE // 4096
MAX_ADDRESS_SPACE = 512 * 1024 * 1024
MAX_CPU_SECONDS = 60


def build(engine: str, data: dict, max_pages: int = MAX_PAGES) -> bytes:
    database = sqlite3.connect(":memory:")
    try:
        database.execute(f"PRAGMA max_page_count = {int(max_pages)}")
        if engine == "dovecot":
            database.execute(
                "CREATE TABLE users(address TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, mailbox_id TEXT NOT NULL"
                " UNIQUE, password_hash TEXT NOT NULL, quota_bytes INTEGER NOT NULL) STRICT"
            )
            database.executemany(
                "INSERT INTO users VALUES(:address, :tenant_id, :mailbox_id, :password_hash, :quota_bytes)",
                data["users"],
            )
        elif engine == "kumomta":
            addresses = [recipient["address"] for recipient in data["recipients"]]
            if len(addresses) != len(set(addresses)):
                message = "Duplicate recipient address"
                raise sqlite3.IntegrityError(message)
            database.execute("CREATE TABLE domains(name TEXT PRIMARY KEY, tenant_id TEXT NOT NULL) STRICT")
            database.execute(
                "CREATE TABLE recipients(address TEXT NOT NULL, tenant_id TEXT NOT NULL, target TEXT NOT NULL,"
                " PRIMARY KEY(address, target)) STRICT"
            )
            database.execute("CREATE TABLE required_tls_domains(name TEXT PRIMARY KEY) STRICT")
            database.execute(
                "CREATE TABLE policy_settings(max_message_bytes INTEGER NOT NULL CHECK(max_message_bytes > 0)) STRICT"
            )
            database.execute("INSERT INTO policy_settings VALUES(?)", (data["max_message_bytes"],))
            database.executemany("INSERT INTO domains VALUES(:name, :tenant_id)", data["domains"])
            database.executemany(
                "INSERT INTO recipients VALUES(?, ?, ?)",
                [(r["address"], r["tenant_id"], target) for r in data["recipients"] for target in r["targets"]],
            )
            database.executemany(
                "INSERT INTO required_tls_domains VALUES(?)", [(name,) for name in data["required_tls_domains"]]
            )
        else:
            raise ValueError(engine)
        database.commit()
        return database.serialize()
    finally:
        database.close()


def main() -> None:
    # Before any caller data is read; the broker's memory and the container's are shared.
    resource.setrlimit(resource.RLIMIT_AS, (MAX_ADDRESS_SPACE, MAX_ADDRESS_SPACE))
    resource.setrlimit(resource.RLIMIT_CPU, (MAX_CPU_SECONDS, MAX_CPU_SECONDS))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NPROC, (0, 0))
    try:
        output = build(sys.argv[1], json.load(sys.stdin.buffer))
    except sqlite3.IntegrityError:
        sys.exit(DUPLICATE_EXIT)
    except sqlite3.OperationalError, MemoryError:
        sys.exit(LIMIT_EXIT)
    sys.stdout.buffer.write(output)


if __name__ == "__main__":
    main()
