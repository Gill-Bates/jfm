#!/usr/bin/env python3
#
# tests/quarantine/test_capacity.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import io
import json
import multiprocessing
import os
import socket
import sqlite3
from dataclasses import replace

import pytest

from app.quarantine import database
from app.quarantine.access import CallerPolicy, Grant
from app.quarantine.disposals import MAX_MARKER
from app.quarantine.models import Code, Limits, StoreError
from app.quarantine.release_models import ObjectRef
from app.quarantine.store import Store
from tests.quarantine.test_disposal import ACTIONS, POLICY, refuse
from tests.quarantine.test_store import DATA, check, command, fixture_store


def quota_worker(tmp_path, limits, tenant, queue, channel):
    with socket.socket(socket.AF_UNIX) as listener, socket.socket(socket.AF_UNIX) as client:
        listener.bind(str(tmp_path / f"{queue}.sock"))
        listener.listen()
        client.connect(listener.getsockname())
        accepted, _ = listener.accept()
        with accepted:
            policy = CallerPolicy((Grant(os.getuid(), frozenset({tenant}), frozenset({"ingest"})),))
            session = policy.register_accepted(listener, accepted)
            with Store(tmp_path / "store", limits, policy) as store:
                channel.send("ready")
                channel.recv()
                try:
                    result = store.ingest(session, command(tenant=tenant, queue=queue), io.BytesIO(DATA))
                    channel.send(("held", result.object_id))
                except StoreError as error:
                    channel.send((error.code.value, ""))


@pytest.mark.parametrize("boundary", ["tenant", "global"])
def test_process_quota_race_reserves_exactly_one_original(tmp_path, boundary):
    base = Limits()
    charge = len(DATA) + 16384 + base.lifecycle_bytes
    if boundary == "tenant":
        limits = replace(base, tenant_bytes=(charge + 1) * 100 // 95)
        tenants = ("tenant", "tenant")
    else:
        limits = replace(base, global_bytes=(base.metadata_bytes + charge + 1) * 100 // 95)
        tenants = ("tenant", "other")
    with fixture_store(tmp_path, limits):
        pass
    (tmp_path / "store.sock").unlink()
    context = multiprocessing.get_context("spawn")
    workers = []
    channels = []
    try:
        for tenant, queue in zip(tenants, ("one", "two"), strict=True):
            parent, child = context.Pipe()
            worker = context.Process(target=quota_worker, args=(tmp_path, limits, tenant, queue, child))
            worker.start()
            child.close()
            workers.append(worker)
            channels.append(parent)
        for channel in channels:
            check(channel.poll(5) and channel.recv() == "ready")
        for channel in channels:
            channel.send("race")
        outcomes = []
        for channel in channels:
            check(channel.poll(8))
            outcomes.append(channel.recv())
        for worker in workers:
            worker.join(5)
            check(worker.exitcode == 0)
        check(sorted(outcome[0] for outcome in outcomes) == ["held", Code.LIMIT.value])
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        check(connection.execute("SELECT count(*),sum(charged) FROM objects").fetchone() == (1, charge))
        check(connection.execute("SELECT count(*) FROM holds").fetchone()[0] == 1)
        connection.close()
        check(len(list((tmp_path / "store/objects").iterdir())) == 1)
        check(next((tmp_path / "store/objects").glob("*/original.eml")).read_bytes() == DATA)
        with fixture_store(tmp_path, limits) as (store, session, *_):
            if boundary == "tenant":
                with pytest.raises(StoreError) as error:
                    store.ingest(session, command(queue="third"), io.BytesIO(DATA))
                check(error.value.code == Code.LIMIT)
    finally:
        for worker in workers:
            if worker.is_alive():
                worker.kill()
                worker.join(2)
        for channel in channels:
            channel.close()


def test_maximum_ingest_transaction_stays_inside_physical_metadata_reserve(tmp_path, monkeypatch):
    limits = replace(Limits(), metadata_pages=2048)
    peaks = []
    original_checkpoint = database.checkpoint_truncate
    with fixture_store(tmp_path, limits) as (store, session, *_):

        def measured(connection):
            sizes = [path.stat().st_size for path in (tmp_path / "store").glob("metadata.sqlite*")]
            wal = tmp_path / "store/metadata.sqlite-wal"
            peaks.append((sum(sizes), wal.stat().st_size if wal.exists() else 0))
            return original_checkpoint(connection)

        monkeypatch.setattr(database, "checkpoint_truncate", measured)
        recipients = tuple(f"recipient{index:03}" for index in range(100))
        check(store.ingest(session, command(*recipients), io.BytesIO(DATA)).held)
        check(any(wal for _, wal in peaks))
        check(all(total <= limits.metadata_bytes and wal <= limits.wal_bytes for total, wal in peaks))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        check(connection.execute("PRAGMA page_count").fetchone()[0] <= limits.metadata_pages)
        check(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        connection.close()


def test_terminal_lifecycle_reserve_survives_full_intake_byte_boundary(tmp_path):
    base = Limits()
    charge = len(DATA) + 16384 + base.lifecycle_bytes
    limits = replace(base, global_bytes=(base.metadata_bytes + charge + 1) * 100 // 95)
    with fixture_store(tmp_path, limits, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        with pytest.raises(StoreError) as error:
            store.ingest(session, command(queue="extra"), io.BytesIO(DATA))
        check(error.value.code == Code.LIMIT)
        refuse(store, session, ref)
        check(store.dispose(session, ref).deleted)
        directory = tmp_path / "store/objects" / ref.object_id
        physical = sum(path.stat().st_size for path in directory.iterdir()) + 4096 * (
            1 + len(list(directory.iterdir()))
        )
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        reserved = connection.execute("SELECT charged FROM objects").fetchone()[0]
        check(reserved == charge - len(DATA) and physical <= reserved)
        check(connection.execute("SELECT count(*) FROM terminal_decisions").fetchone()[0] == 1)
        connection.close()


def test_terminal_transactions_fit_after_metadata_growth_refusal(tmp_path):
    limits = replace(Limits(), metadata_pages=96, lifecycle_bytes=65536)
    with fixture_store(tmp_path, limits, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        with pytest.raises(StoreError) as error:
            store.ingest(session, command("a", "b", "c", "d"), io.BytesIO(DATA))
        check(error.value.code == Code.LIMIT)
        ref = ObjectRef("tenant", result.object_id, "recipient")
        refuse(store, session, ref)
        check(store.dispose(session, ref).deleted)
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        check(connection.execute("PRAGMA page_count").fetchone()[0] <= limits.metadata_pages)
        check(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        connection.close()


def foreign_uid_peer(channel, address):
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(address)
        channel.send("connected")
        channel.recv()


def test_real_foreign_uid_peer_denied_before_store_access(tmp_path):
    check(os.getuid() == 0)
    context = multiprocessing.get_context("spawn")
    parent, child = context.Pipe()
    address = b"\0quarantine-uid-" + os.urandom(12).hex().encode()
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(address)
        listener.listen()
        listener.settimeout(5)
        worker = context.Process(target=foreign_uid_peer, args=(child, address))
        worker.start()
        child.close()
        try:
            accepted, _ = listener.accept()
            with accepted:
                policy = CallerPolicy((Grant(os.getuid(), frozenset({"tenant"}), frozenset({"ingest"})),))
                with pytest.raises(StoreError) as error:
                    policy.register_accepted(listener, accepted)
                check(error.value.code == Code.DENIED)
                check(parent.poll(5) and parent.recv() == "connected")
                parent.send("done")
            worker.join(5)
            check(worker.exitcode == 0)
        finally:
            if worker.is_alive():
                worker.kill()
                worker.join(2)
            parent.close()
    check(not (tmp_path / "store").exists())


def long_recipients(start):
    return tuple(f"recipient{index:03}".ljust(128, "x") for index in range(start, start + 100))


def test_cumulative_recipient_admission_reserves_disposable_representation(tmp_path):
    limits = replace(Limits(), metadata_pages=2048)
    first, second = long_recipients(0), long_recipients(100)
    with fixture_store(tmp_path, limits, actions=ACTIONS, terminal_policy=POLICY) as (store, session, *_):
        result = store.ingest(session, command(*first), io.BytesIO(DATA))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        identity = connection.execute("SELECT identity FROM store_state").fetchone()[0]
        oversized = json.dumps(
            {
                "version": 1,
                "store": identity,
                "generation": 0,
                "object": result.object_id,
                "tenant": "tenant",
                "length": len(DATA),
                "digest": command().digest,
                "holds": [(recipient, "refused") for recipient in (*first, *second)],
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
        check(len(oversized) > MAX_MARKER)
        statements = (
            "SELECT * FROM objects",
            "SELECT * FROM holds",
            "SELECT * FROM ingest_batches",
            "SELECT * FROM batch_members",
            "SELECT * FROM store_state",
        )
        before = [connection.execute(statement).fetchall() for statement in statements]

        class Observed(io.BytesIO):
            reads = 0

            def read(self, size=-1):
                self.reads += 1
                return super().read(size)

        stream = Observed(DATA)
        with pytest.raises(StoreError) as error:
            store.ingest(session, command(*second), stream)
        check(error.value.code == Code.LIMIT and stream.reads == 0)
        check([connection.execute(statement).fetchall() for statement in statements] == before)
        check(store.ingest(session, command(*reversed(first)), io.BytesIO(DATA)).held)
        check([connection.execute(statement).fetchall() for statement in statements] == before)
        original_charge = connection.execute("SELECT charged FROM objects").fetchone()[0]
        for recipient in first:
            refuse(store, session, ObjectRef("tenant", result.object_id, recipient))
        check(store.dispose(session, ObjectRef("tenant", result.object_id, first[0])).deleted)
        directory = tmp_path / "store/objects" / result.object_id
        check((directory / "disposal.json").stat().st_size <= MAX_MARKER)
        check(not (directory / "original.eml").exists())
        check(connection.execute("SELECT charged FROM objects").fetchone()[0] == original_charge - len(DATA))
        check(connection.execute("SELECT count(*) FROM terminal_decisions").fetchone()[0] == len(first))
        connection.close()
