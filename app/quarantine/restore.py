#!/usr/bin/env python3
#
# app/quarantine/restore.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass
from enum import StrEnum

from .disposals import MAX_MARKER
from .models import CHUNK, Code, Ingest, QueueIdentity, State, StoreError, identifier
from .release_models import MAX_RELEASE_ATTEMPTS, ObjectRef, ReleaseClaim

ANOMALY_FIELDS = 2
INODE_ALLOWANCE = 4096
METADATA_LEAF_LIMIT = 16384


@dataclass(frozen=True)
class RestoreRequest:
    key: str
    store_id: str

    def __post_init__(self):
        identifier(self.key)
        identifier(self.store_id)


class AnomalyKind(StrEnum):
    MISSING = "missing_original"
    ORPHAN = "orphan_object"
    TERMINAL_MISMATCH = "terminal_mismatch"


@dataclass(frozen=True)
class Anomaly:
    object_id: str
    kind: AnomalyKind

    def __post_init__(self):
        identifier(self.object_id)
        if not isinstance(self.kind, AnomalyKind):
            raise StoreError(Code.INTEGRITY)


@dataclass(frozen=True)
class RestoreReport:
    store_id: str
    generation: int
    fenced_holds: int
    anomalies: tuple[Anomaly, ...]

    def __post_init__(self):
        identifier(self.store_id)
        if (
            type(self.generation) is not int
            or not 0 < self.generation < 2**63
            or type(self.fenced_holds) is not int
            or self.fenced_holds < 0
            or type(self.anomalies) is not tuple
            or any(not isinstance(item, Anomaly) for item in self.anomalies)
        ):
            raise StoreError(Code.INTEGRITY)


class Restores:
    def __init__(self, store, exclusive, verify, check_accounting):
        self.store = store
        self.exclusive = exclusive
        self.verify = verify
        self.check_accounting = check_accounting

    def validate(self, session, command):
        if not isinstance(command, RestoreRequest):
            raise StoreError(Code.INVALID)
        self.store.callers.require(session, "maintain")
        if not self.store.restore_enabled:
            raise StoreError(Code.DENIED)
        try:
            with self.exclusive(restore=True):
                with self.store.database.opened(read_only=True) as connection:
                    identity, generation = connection.execute("SELECT identity,generation FROM store_state").fetchone()
                    if identity != command.store_id:
                        raise StoreError(Code.CONFLICT)
                    prior = connection.execute("SELECT request_key,report FROM restore_runs").fetchone()
                    self.store.database.integrity(connection)
                    self.check_accounting(connection)
                    if prior:
                        if prior[0] != command.key:
                            raise StoreError(Code.CONFLICT)
                        report = self.report(prior[1])
                        if (report.store_id, report.generation) != (identity, generation):
                            raise StoreError(Code.INTEGRITY)
                        anomalies, _ = self._inventory(connection, identity)
                        if anomalies != report.anomalies:
                            raise StoreError(Code.RECOVERY)
                    else:
                        anomalies, fenced = self._inventory(connection, identity)
                        report = RestoreReport(identity, generation + 1, fenced, anomalies)
                if prior is None:
                    self._commit(command, report)
                self.store.finish_restore(report)
        except OSError, sqlite3.Error, ValueError:
            raise StoreError(Code.UNAVAILABLE) from None
        return report

    @staticmethod
    def report(encoded):
        value = json.loads(encoded)
        if (
            not isinstance(value, dict)
            or set(value) != {"store_id", "generation", "fenced_holds", "anomalies"}
            or not isinstance(value["anomalies"], list)
            or any(not isinstance(item, list) or len(item) != ANOMALY_FIELDS for item in value["anomalies"])
        ):
            raise StoreError(Code.INTEGRITY)
        return RestoreReport(
            value["store_id"],
            value["generation"],
            value["fenced_holds"],
            tuple(Anomaly(item[0], AnomalyKind(item[1])) for item in value["anomalies"]),
        )

    def _inventory(self, connection, identity):
        limits = self.store.limits
        rows = connection.execute(
            "SELECT id,tenant,producer,epoch,queue_id,length,digest,phase FROM objects LIMIT ?", (limits.objects + 1,)
        ).fetchall()
        self._count(len(rows), limits.objects)
        names = set(self.store.files.names(self.store.files.objects, limits.objects))
        anomalies = []
        for orphan in sorted(names - {row[0] for row in rows}):
            identifier(orphan)
            directory = self.store.files.directory(self.store.files.objects, orphan)
            try:
                self._leaves(directory, limits.message_bytes)
            finally:
                os.close(directory)
            anomalies.append(Anomaly(orphan, AnomalyKind.ORPHAN))
        for object_id, *metadata in rows:
            identifier(object_id)
            validated = Ingest(metadata[0], ("validation",), QueueIdentity(*metadata[1:4]), metadata[4], metadata[5])
            self._count(validated.length, limits.message_bytes)
            self._dispositions(connection, object_id)
            self._leases(connection, object_id, metadata, identity)
            if object_id not in names:
                anomalies.append(Anomaly(object_id, AnomalyKind.MISSING))
                continue
            directory = self.store.files.directory(self.store.files.objects, object_id)
            try:
                leaves, footprint = self._leaves(directory, metadata[4])
                charged = connection.execute("SELECT charged FROM objects WHERE id=?", (object_id,)).fetchone()[0]
                self._count(footprint, charged)
                self._manifest(connection, directory, object_id, metadata, identity)
                if "disposal.json" in leaves:
                    anomaly = self._terminal(connection, directory, object_id, (metadata, identity))
                    anomalies.extend(() if anomaly is None else (anomaly,))
                elif "original.eml" not in leaves:
                    anomalies.append(Anomaly(object_id, AnomalyKind.MISSING))
                else:
                    publication = self.verify(object_id, tuple(metadata[:6]), identity)
                    self._batch(connection, object_id, publication)
                    if metadata[6] in ("deleted", "deleting"):
                        anomalies.append(Anomaly(object_id, AnomalyKind.TERMINAL_MISMATCH))
            finally:
                os.close(directory)
        self._count(connection.execute("SELECT count(*) FROM holds").fetchone()[0], limits.holds)
        count = connection.execute(
            "SELECT count(*) FROM holds WHERE state IN ('held','preparing','release_requested')"
        ).fetchone()[0]
        self._count(count, limits.holds)
        return tuple(anomalies), count

    def _leaves(self, directory, original_limit):
        leaves = set(self.store.files.names(directory, 4))
        if leaves - {"original.eml", "manifest.json", "disposal.json", "disposal.part"}:
            raise StoreError(Code.INTEGRITY)
        footprint = INODE_ALLOWANCE * (1 + len(leaves))
        for leaf in leaves:
            with self.store.files.leaf(directory, leaf) as descriptor:
                size = os.fstat(descriptor).st_size
                self._count(size, original_limit if leaf == "original.eml" else METADATA_LEAF_LIMIT)
                footprint += size
        return leaves, footprint

    def _manifest(self, connection, directory, object_id, metadata, identity):
        with self.store.files.leaf(directory, "manifest.json") as descriptor:
            value = json.loads(os.read(descriptor, METADATA_LEAF_LIMIT + 1))
        if not isinstance(value, dict):
            raise StoreError(Code.INTEGRITY)
        recipients = value.get("recipients")
        if not isinstance(recipients, list):
            raise StoreError(Code.INTEGRITY)
        validated = Ingest(metadata[0], tuple(recipients), QueueIdentity(*metadata[1:4]), metadata[4], metadata[5])
        if (
            value.get("version"),
            value.get("store"),
            value.get("object"),
            value.get("tenant"),
            value.get("length"),
            value.get("digest"),
            value.get("queue"),
        ) != (1, identity, object_id, validated.tenant, validated.length, validated.digest, list(metadata[1:4])):
            raise StoreError(Code.INTEGRITY)
        identifier(value.get("batch"))
        self._batch(connection, object_id, (value["batch"], tuple(recipients)))

    @staticmethod
    def _count(count, limit):
        if count > limit:
            raise StoreError(Code.LIMIT)

    @staticmethod
    def _batch(connection, object_id, publication):
        batch_id, recipients = publication
        row = connection.execute("SELECT object_id,members FROM ingest_batches WHERE id=?", (batch_id,)).fetchone()
        members = connection.execute(
            "SELECT recipient,novel FROM batch_members WHERE batch_id=? ORDER BY recipient", (batch_id,)
        ).fetchall()
        if (
            row is None
            or row[0] != object_id
            or json.loads(row[1]) != list(recipients)
            or members != [(recipient, 1) for recipient in recipients]
        ):
            raise StoreError(Code.INTEGRITY)

    @staticmethod
    def _dispositions(connection, object_id):
        invalid = connection.execute(
            """SELECT 1 FROM holds h WHERE h.object_id=? AND
            ((h.state IN ('refused','expired','deleted') AND NOT EXISTS
                (SELECT 1 FROM terminal_decisions t WHERE t.object_id=h.object_id AND t.recipient=h.recipient
                AND t.target=h.state)) OR (h.state='released' AND NOT EXISTS
                (SELECT 1 FROM release_attempts a JOIN release_receipts r ON r.attempt_id=a.id
                WHERE a.object_id=h.object_id AND a.recipient=h.recipient AND a.outcome='positive'
                AND r.outcome='accepted' AND r.acceptance_id IS NOT NULL))) LIMIT 1""",
            (object_id,),
        ).fetchone()
        if invalid:
            raise StoreError(Code.INTEGRITY)

    def _leases(self, connection, object_id, metadata, identity):
        holds = connection.execute(
            "SELECT tenant,recipient,state,expires FROM holds WHERE object_id=? LIMIT ?",
            (object_id, self.store.limits.holds + 1),
        ).fetchall()
        self._count(len(holds), self.store.limits.holds)
        for tenant, recipient, state, expires in holds:
            identifier(recipient)
            if tenant != metadata[0] or state not in State or type(expires) is not int or expires < 0:
                raise StoreError(Code.INTEGRITY)
        requests = connection.execute(
            "SELECT id,tenant,recipient,request_key FROM release_requests WHERE object_id=? LIMIT ?",
            (object_id, self.store.limits.holds * MAX_RELEASE_ATTEMPTS + 1),
        ).fetchall()
        self._count(len(requests), self.store.limits.holds * MAX_RELEASE_ATTEMPTS)
        for request_id, tenant, recipient, key in requests:
            for value in (request_id, recipient, key):
                identifier(value)
            if tenant != metadata[0]:
                raise StoreError(Code.INTEGRITY)
        generation = connection.execute("SELECT generation FROM store_state WHERE id=1").fetchone()[0]
        rows = connection.execute(
            "SELECT * FROM release_attempts WHERE object_id=? LIMIT ?",
            (object_id, self.store.limits.holds * MAX_RELEASE_ATTEMPTS + 1),
        ).fetchall()
        self._count(len(rows), self.store.limits.holds * MAX_RELEASE_ATTEMPTS)
        for row in rows:
            ref = ObjectRef(metadata[0], object_id, row[3])
            claim = ReleaseClaim(ref, row[1], row[4], row[0], row[5], row[6], row[7], row[8], row[10], row[9])
            request = connection.execute(
                "SELECT tenant,object_id,recipient FROM release_requests WHERE id=?", (claim.request_id,)
            ).fetchone()
            if (
                request != (ref.tenant, object_id, ref.recipient)
                or claim.store_id != identity
                or claim.generation > generation
                or claim.digest != metadata[5]
            ):
                raise StoreError(Code.INTEGRITY)

    def _terminal(self, connection, directory, object_id, context):
        row, identity = context
        with self.store.files.leaf(directory, "disposal.json") as descriptor:
            if os.fstat(descriptor).st_size > MAX_MARKER:
                raise StoreError(Code.LIMIT)
            encoded = os.read(descriptor, MAX_MARKER + 1).decode()
        value = json.loads(encoded)
        if not isinstance(value, dict):
            raise StoreError(Code.INTEGRITY)
        holds = connection.execute(
            "SELECT recipient,state FROM holds WHERE object_id=? ORDER BY recipient", (object_id,)
        ).fetchall()
        if (value.get("store"), value.get("object"), value.get("tenant"), value.get("length"), value.get("digest")) != (
            identity,
            object_id,
            row[0],
            row[4],
            row[5],
        ):
            raise StoreError(Code.INTEGRITY)
        intent = connection.execute("SELECT manifest FROM disposals WHERE object_id=?", (object_id,)).fetchone()
        generation = connection.execute("SELECT generation FROM store_state WHERE id=1").fetchone()[0]
        if (
            value.get("version") != 1
            or type(value.get("generation")) is not int
            or not 0 <= value["generation"] <= generation
        ):
            raise StoreError(Code.INTEGRITY)
        leaves = set(self.store.files.names(directory, 4))
        if "original.eml" in leaves:
            self._original_digest(directory, row)
        if (
            intent is None
            or intent[0] != encoded
            or value.get("holds") != [list(item) for item in holds]
            or row[6] not in ("deleted", "deleting")
            or (row[6] == "deleted" and "original.eml" in leaves)
        ):
            return Anomaly(object_id, AnomalyKind.TERMINAL_MISMATCH)
        return None

    def _original_digest(self, directory, metadata):
        with self.store.files.leaf(directory, "original.eml") as descriptor:
            digest = hashlib.sha256()
            size = 0
            while data := os.read(descriptor, CHUNK):
                size += len(data)
                self._count(size, metadata[4])
                digest.update(data)
            if size != metadata[4] or digest.hexdigest() != metadata[5]:
                raise StoreError(Code.INTEGRITY)

    def _commit(self, command, report):
        encoded = json.dumps(
            {
                "store_id": report.store_id,
                "generation": report.generation,
                "fenced_holds": report.fenced_holds,
                "anomalies": [[item.object_id, item.kind.value] for item in report.anomalies],
            },
            separators=(",", ":"),
        )
        with self.store.database.opened() as connection:
            self.store.database.capacity(connection, new_records=1)
            with self.store.database.transaction(connection):
                connection.execute("UPDATE store_state SET generation=? WHERE id=1", (report.generation,))
                connection.execute(
                    """UPDATE holds SET prior_state=state,state='error'
                    WHERE state IN ('held','preparing','release_requested')"""
                )
                connection.execute("UPDATE ingest_batches SET phase='error' WHERE phase='preparing'")
                connection.execute(
                    "UPDATE release_requests SET state='uncertain' WHERE state IN ('requested','claimed')"
                )
                connection.execute("UPDATE release_attempts SET outcome='uncertain' WHERE outcome='live'")
                for anomaly in report.anomalies:
                    connection.execute(
                        "UPDATE holds SET prior_state=state,state='error' WHERE object_id=? AND state<>'error'",
                        (anomaly.object_id,),
                    )
                connection.execute("INSERT INTO restore_runs VALUES(1,?,?)", (command.key, encoded))
