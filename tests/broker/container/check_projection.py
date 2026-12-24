#!/usr/bin/env python3
#
# tests/broker/container/check_projection.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Store commands reach native engines through the real broker; run by run-projection.sh."""

import sqlite3
import sys
import time

sys.path.insert(0, "/opt/jfm")

from app.manager.access import SYSTEM
from app.manager.database import open_store
from app.manager.store import (
    AliasCommand,
    DomainCommand,
    EnabledCommand,
    MailboxCommand,
    PasswordCommand,
)

POLICY = "/var/lib/jfm/projections/kumomta/current/policy.sqlite"


def wait(store):
    """The running manager transfers; this process only commits and watches."""
    deadline = time.monotonic() + 90
    while store.open_jobs():
        if time.monotonic() > deadline:
            message = f"Jobs stayed open: {store.apply_problems()}"
            raise RuntimeError(message)
        time.sleep(0.2)


def create(password_hash):
    store = open_store().acting(SYSTEM)
    for tenant in ("one", "two"):
        store.create_tenant(tenant, tenant)
        store.add_domain(DomainCommand(tenant, f"{tenant}-domain", f"{tenant}.test", 0, "domain"))
        mailbox = MailboxCommand(tenant, f"{tenant}-user", f"{tenant}-domain", "user", 0, True, 1, "mailbox")
        store.add_mailbox(mailbox)
        store.set_mailbox_password(PasswordCommand(tenant, f"{tenant}-user", password_hash, 2, "password"))
        # The role addresses get a mailbox of their own: the script disables the other one.
        roles = MailboxCommand(tenant, f"{tenant}-roles", f"{tenant}-domain", "roles", 0, True, 3, "roles")
        store.add_mailbox(roles)
        store.set_mailbox_password(PasswordCommand(tenant, f"{tenant}-roles", password_hash, 4, "roles-password"))
        for revision, role in enumerate(("postmaster", "abuse"), 5):
            alias = AliasCommand(
                tenant, f"{tenant}-{role}", f"{tenant}-domain", role, (f"roles@{tenant}.test",), revision, role
            )
            store.add_alias(alias)
        store.set_domain_enabled(EnabledCommand(tenant, f"{tenant}-domain", True, 7, "enable"))
    sys.stdout.write(f"committed, {len(store.open_jobs())} job(s) open\n")


def switch(value):
    """Switch tenant one's mailbox; a no-op when it already has the wanted state."""
    store = open_store().acting(SYSTEM)
    wanted = bool(int(value))
    row = store.connection.execute("SELECT enabled FROM mailboxes WHERE id = 'one-user'").fetchone()
    if bool(row[0]) != wanted:
        revision = store.connection.execute("SELECT revision FROM tenants WHERE id = 'one'").fetchone()[0]
        store.set_mailbox_enabled(EnabledCommand("one", "one-user", wanted, revision, f"toggle-{revision}"))
    return store


def recipients():
    with sqlite3.connect(f"file:{POLICY}?mode=ro", uri=True) as database:
        query = "SELECT address FROM recipients WHERE target = address ORDER BY address"
        sys.stdout.write(",".join(row[0] for row in database.execute(query)) + "\n")


def aliases():
    with sqlite3.connect(f"file:{POLICY}?mode=ro", uri=True) as database:
        query = "SELECT address, target FROM recipients WHERE target <> address ORDER BY address, target"
        sys.stdout.write(",".join(f"{address}>{target}" for address, target in database.execute(query)) + "\n")


if __name__ == "__main__":
    step = sys.argv[1]
    if step == "enabled":
        wait(switch(sys.argv[2]))
    elif step == "create":
        create(sys.argv[2])
    elif step == "wait":
        wait(open_store().acting(SYSTEM))
    else:
        {"recipients": recipients, "aliases": aliases}[step]()
