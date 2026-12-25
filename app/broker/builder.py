#!/usr/bin/env python3
#
# app/broker/builder.py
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
            database.execute(
                "CREATE TABLE domains(name TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,"
                " enabled INTEGER NOT NULL CHECK(enabled IN (0,1))) STRICT"
            )
            database.execute(
                "CREATE TABLE occupied(address TEXT PRIMARY KEY, tenant_id TEXT NOT NULL,"
                " kind TEXT NOT NULL CHECK(kind IN ('mailbox','alias')), receive_state TEXT NOT NULL"
                " CHECK(receive_state IN ('ready','domain_disabled','mailbox_disabled','no_password',"
                " 'receive_blocked','no_live_target'))) STRICT"
            )
            database.execute(
                "CREATE TABLE senders(address TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, mailbox TEXT NOT NULL) STRICT"
            )
            database.execute(
                "CREATE TABLE catchalls(domain TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, target TEXT NOT NULL) STRICT"
            )
            database.execute(
                "CREATE TABLE recipients(address TEXT NOT NULL, tenant_id TEXT NOT NULL, target TEXT NOT NULL,"
                " PRIMARY KEY(address, target)) STRICT"
            )
            database.execute(
                "CREATE TABLE send_limits(mailbox TEXT PRIMARY KEY, hour INTEGER NOT NULL, hour_since INTEGER NOT NULL,"
                " day INTEGER NOT NULL, day_since INTEGER NOT NULL) STRICT"
            )
            database.executemany(
                "INSERT INTO send_limits VALUES(:mailbox, :hour, :hour_since, :day, :day_since)",
                data.get("send_limits", []),
            )
            database.execute("CREATE TABLE required_tls_domains(name TEXT PRIMARY KEY) STRICT")
            database.execute(
                "CREATE TABLE policy_settings(max_message_bytes INTEGER NOT NULL CHECK(max_message_bytes > 0)) STRICT"
            )
            database.execute("INSERT INTO policy_settings VALUES(?)", (data["max_message_bytes"],))
            database.executemany("INSERT INTO domains VALUES(:name, :tenant_id, :enabled)", data["domains"])
            database.executemany(
                "INSERT INTO occupied VALUES(:address, :tenant_id, :kind, :receive_state)", data["occupied"]
            )
            database.executemany("INSERT INTO senders VALUES(:address, :tenant_id, :mailbox)", data["senders"])
            database.executemany("INSERT INTO catchalls VALUES(:domain, :tenant_id, :target)", data["catchalls"])
            database.executemany(
                "INSERT INTO recipients VALUES(?, ?, ?)",
                [(r["address"], r["tenant_id"], target) for r in data["recipients"] for target in r["targets"]],
            )
            database.executemany(
                "INSERT INTO required_tls_domains VALUES(?)", [(name,) for name in data["required_tls_domains"]]
            )
            invalid = database.execute("""SELECT 1 FROM occupied o LEFT JOIN domains d
                ON d.name = substr(o.address, instr(o.address, '@') + 1)
                WHERE d.name IS NULL OR d.tenant_id <> o.tenant_id
                OR (d.enabled = 0) <> (o.receive_state = 'domain_disabled')
                OR (o.kind = 'alias' AND o.receive_state NOT IN ('ready','domain_disabled','no_live_target'))
                OR (o.kind = 'mailbox' AND o.receive_state = 'no_live_target')
                OR (o.receive_state = 'ready') <> EXISTS(SELECT 1 FROM recipients r WHERE r.address = o.address)
                UNION ALL SELECT 1 FROM recipients r LEFT JOIN occupied o ON o.address = r.address
                LEFT JOIN occupied t ON t.address = r.target
                WHERE o.address IS NULL OR o.tenant_id <> r.tenant_id OR o.receive_state <> 'ready'
                OR t.address IS NULL OR t.tenant_id <> r.tenant_id OR t.kind <> 'mailbox' OR t.receive_state <> 'ready'
                OR NOT EXISTS(SELECT 1 FROM recipients s WHERE s.address = t.address AND s.target = t.address
                              AND s.tenant_id = t.tenant_id)
                OR (o.kind = 'mailbox' AND r.target <> r.address)
                UNION ALL SELECT 1 FROM senders s LEFT JOIN occupied o ON o.address = s.address
                LEFT JOIN occupied m ON m.address = s.mailbox
                WHERE o.address IS NULL OR o.tenant_id <> s.tenant_id OR m.address IS NULL
                OR m.tenant_id <> s.tenant_id OR m.kind <> 'mailbox'
                OR m.receive_state NOT IN ('ready','receive_blocked')
                OR NOT EXISTS(SELECT 1 FROM senders self WHERE self.address = m.address
                              AND self.mailbox = m.address AND self.tenant_id = m.tenant_id)
                OR (o.kind = 'mailbox' AND s.address <> s.mailbox)
                OR (o.kind = 'alias' AND (o.receive_state <> 'ready'
                    OR (SELECT count(*) FROM recipients r WHERE r.address = o.address) <> 1
                    OR NOT EXISTS(SELECT 1 FROM recipients r WHERE r.address = o.address AND r.target = s.mailbox)))
                UNION ALL SELECT 1 FROM occupied o WHERE o.kind = 'mailbox'
                AND o.receive_state IN ('ready','receive_blocked')
                AND NOT EXISTS(SELECT 1 FROM senders s WHERE s.address = o.address AND s.mailbox = o.address)
                UNION ALL SELECT 1 FROM catchalls c LEFT JOIN domains d ON d.name = c.domain
                LEFT JOIN occupied o ON o.address = c.target
                WHERE d.name IS NULL OR d.enabled <> 1 OR d.tenant_id <> c.tenant_id
                OR o.address IS NULL OR o.tenant_id <> c.tenant_id OR o.kind <> 'mailbox' OR o.receive_state <> 'ready'
                OR substr(c.target, instr(c.target, '@') + 1) <> c.domain LIMIT 1""").fetchone()
            if invalid:
                message = "Inconsistent reception namespace"
                raise sqlite3.IntegrityError(message)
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
