#!/usr/bin/env python3
#
# app/quarantine/disposals.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager

from .models import CHUNK, Code, State, StoreError, identifier
from .release_models import ObjectRef
from .terminal_models import (
    DisposalResult,
    DispositionRequest,
    ExpiryRequest,
    Reason,
    TerminalResult,
)

MAX_MARKER = 16384


def marker_bytes(object_id, owner, original, holds):
    identity, generation = owner
    tenant, length, digest = original
    return json.dumps(
        {
            "version": 1,
            "store": identity,
            "generation": generation,
            "object": object_id,
            "tenant": tenant,
            "length": length,
            "digest": digest,
            "holds": holds,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode()


class Disposals:
    def __init__(self, store, policy, exclusive, verify):
        self.store = store
        self.policy = policy
        self.exclusive = exclusive
        self.verify = verify

    @contextmanager
    def _operation(self, session, action, ref):
        self.store.callers.require(session, action, ref.tenant, ref.recipient)
        try:
            with self.exclusive(), self.store.database.opened() as connection:
                yield connection
        except OSError, sqlite3.Error, ValueError:
            raise StoreError(Code.UNAVAILABLE) from None

    @staticmethod
    def _no_send(connection, ref):
        if connection.execute(
            """SELECT 1 FROM release_attempts WHERE object_id=? AND recipient=?
            AND outcome IN ('live','uncertain')""",
            (ref.object_id, ref.recipient),
        ).fetchone():
            raise StoreError(Code.RELEASE_UNCERTAIN)

    def _decide(self, connection, command, target):
        ref = command.ref
        hold = connection.execute(
            """SELECT h.state,o.phase FROM holds h JOIN objects o ON o.id=h.object_id
            WHERE h.tenant=? AND h.object_id=? AND h.recipient=?""",
            (ref.tenant, ref.object_id, ref.recipient),
        ).fetchone()
        if hold is None:
            raise StoreError(Code.DENIED)
        previous = connection.execute(
            "SELECT decision_key,target,reason FROM terminal_decisions WHERE object_id=? AND recipient=?",
            (ref.object_id, ref.recipient),
        ).fetchone()
        if previous:
            if previous != (command.key, target, command.reason.value):
                raise StoreError(Code.CONFLICT)
            return TerminalResult(ref, State(target), command.reason)
        self._no_send(connection, ref)
        if hold[0] not in ("held", "release_requested") or hold[1] != "ready":
            raise StoreError(Code.CONFLICT)
        self.store.database.capacity(connection)
        with self.store.database.transaction(connection):
            connection.execute(
                "INSERT INTO terminal_decisions VALUES(?,?,?,?,?)",
                (ref.object_id, ref.recipient, command.key, target, command.reason.value),
            )
            connection.execute(
                "UPDATE holds SET state=?,prior_state=state WHERE object_id=? AND recipient=?",
                (target, ref.object_id, ref.recipient),
            )
        return TerminalResult(ref, State(target), command.reason)

    def refuse(self, session, command, *, delete=False):
        if not isinstance(command, DispositionRequest):
            raise StoreError(Code.INVALID)
        allowed = self.policy.delete if delete else self.policy.refuse
        reason = Reason.OPERATOR_DELETE if delete else Reason.OPERATOR_REFUSAL
        if not allowed:
            raise StoreError(Code.DENIED)
        if command.reason != reason:
            raise StoreError(Code.INVALID)
        with self._operation(session, "terminal_decide", command.ref) as connection:
            return self._decide(connection, command, "deleted" if delete else "refused")

    def expire(self, session, command):
        try:
            return self._expire(session, command)
        except OSError, sqlite3.Error, ValueError:
            raise StoreError(Code.UNAVAILABLE) from None

    def _expire(self, session, command):
        if not isinstance(command, ExpiryRequest):
            raise StoreError(Code.INVALID)
        if not self.policy.expire:
            raise StoreError(Code.DENIED)
        _, permitted = self.store.callers.scope(session, "expire", command.tenant)
        results = []
        with self.exclusive(), self.store.database.opened() as connection:
            high = connection.execute("SELECT clock FROM store_state WHERE id=1").fetchone()[0]
            now = max(int(time.time()), high)
            sql = """SELECT h.object_id,h.recipient FROM holds h JOIN objects o ON o.id=h.object_id
                WHERE h.tenant=? AND h.state IN ('held','release_requested') AND o.phase='ready' AND h.expires<=?"""
            values = [command.tenant, now]
            if permitted is not None:
                if not permitted:
                    return ()
                sql += " AND h.recipient IN (" + ",".join("?" for _ in permitted) + ")"
                values.extend(sorted(permitted))
            sql += " ORDER BY h.object_id,h.recipient LIMIT ?"
            values.append(command.limit)
            rows = connection.execute(sql, values).fetchall()
            self.store.database.capacity(connection)
            with self.store.database.transaction(connection):
                connection.execute("UPDATE store_state SET clock=? WHERE id=1", (now,))
            for object_id, recipient in rows:
                ref = ObjectRef(command.tenant, object_id, recipient)
                live = connection.execute(
                    """SELECT 1 FROM release_attempts WHERE object_id=? AND recipient=?
                    AND outcome IN ('live','uncertain')""",
                    (object_id, recipient),
                ).fetchone()
                if live:
                    self.store.releases.reconcile_expired(connection)
                    continue
                results.append(
                    self._decide(connection, DispositionRequest(ref, "expiry", Reason.RETENTION_EXPIRED), "expired")
                )
        return tuple(results)

    def _manifest(self, connection, object_id, *, recovering=False):
        row = connection.execute(
            "SELECT tenant,producer,epoch,queue_id,length,digest,phase FROM objects WHERE id=?", (object_id,)
        ).fetchone()
        if row is None:
            raise StoreError(Code.DENIED)
        holds = connection.execute(
            "SELECT recipient,state FROM holds WHERE object_id=? ORDER BY recipient LIMIT ?",
            (object_id, self.store.limits.holds + 1),
        ).fetchall()
        if len(holds) > self.store.limits.holds:
            raise StoreError(Code.LIMIT)
        allowed = {"refused", "expired", "deleted"}
        if self.policy.dispose_released or recovering:
            allowed.add("released")
        if not holds or any(state not in allowed for _, state in holds):
            raise StoreError(Code.CONFLICT)
        if connection.execute(
            "SELECT 1 FROM release_attempts WHERE object_id=? AND outcome IN ('live','uncertain')", (object_id,)
        ).fetchone():
            raise StoreError(Code.RELEASE_UNCERTAIN)
        identity, generation = connection.execute("SELECT identity,generation FROM store_state").fetchone()
        marker = marker_bytes(object_id, (identity, generation), (row[0], row[4], row[5]), holds)
        if len(marker) > MAX_MARKER:
            raise StoreError(Code.LIMIT)
        return row, marker

    def dispose(self, session, ref):
        if not isinstance(ref, ObjectRef):
            raise StoreError(Code.INVALID)
        if not self.policy.dispose:
            raise StoreError(Code.DENIED)
        with self._operation(session, "dispose", ref) as connection:
            _, permitted = self.store.callers.scope(session, "dispose", ref.tenant)
            references = connection.execute(
                "SELECT recipient FROM holds WHERE object_id=?", (ref.object_id,)
            ).fetchall()
            if permitted is not None and any(recipient not in permitted for (recipient,) in references):
                raise StoreError(Code.DENIED)
            exists = connection.execute(
                "SELECT 1 FROM holds WHERE tenant=? AND object_id=? AND recipient=?",
                (ref.tenant, ref.object_id, ref.recipient),
            ).fetchone()
            if not exists:
                raise StoreError(Code.DENIED)
            row, marker = self._manifest(connection, ref.object_id)
            intent = connection.execute(
                "SELECT manifest,phase FROM disposals WHERE object_id=?", (ref.object_id,)
            ).fetchone()
            if intent is None:
                if row[6] != "ready":
                    raise StoreError(Code.CONFLICT)
                identity = connection.execute("SELECT identity FROM store_state").fetchone()[0]
                self.verify(ref.object_id, row[:6], identity)
                self.store.database.capacity(connection)
                with self.store.database.transaction(connection):
                    connection.execute("INSERT INTO disposals VALUES(?,?,'intent')", (ref.object_id, marker.decode()))
                    connection.execute("UPDATE objects SET phase='deleting' WHERE id=?", (ref.object_id,))
            elif json.loads(intent[0]) | {"generation": json.loads(marker)["generation"]} != json.loads(marker):
                raise StoreError(Code.RECOVERY)
            self.resume(connection, ref.object_id)
        return DisposalResult(ref.object_id, True)

    def resume(self, connection, object_id):
        identifier(object_id)
        intent = connection.execute("SELECT manifest,phase FROM disposals WHERE object_id=?", (object_id,)).fetchone()
        if intent is None:
            raise StoreError(Code.RECOVERY)
        marker = intent[0].encode()
        metadata = json.loads(marker)
        row, current = self._manifest(connection, object_id, recovering=True)
        expected = json.loads(current)
        self._generation(metadata, expected)
        expected["generation"] = metadata["generation"]
        if json.dumps(expected, separators=(",", ":"), sort_keys=True).encode() != marker or row[6] not in (
            "deleting",
            "deleted",
        ):
            raise StoreError(Code.RECOVERY)
        directory = self.store.files.directory(self.store.files.objects, object_id)
        try:
            names = set(self.store.files.names(directory, 4))
            if names - {"original.eml", "manifest.json", "disposal.json", "disposal.part"}:
                raise StoreError(Code.INTEGRITY)
            if "disposal.json" not in names:
                if "original.eml" not in names:
                    raise StoreError(Code.RECOVERY)
                with self.store.files.leaf(directory, "disposal.part", create=True) as descriptor:
                    if os.fstat(descriptor).st_size > MAX_MARKER:
                        raise StoreError(Code.INTEGRITY)
                    if os.pwrite(descriptor, marker, 0) != len(marker):
                        raise StoreError(Code.UNAVAILABLE)
                    os.ftruncate(descriptor, len(marker))
                    os.fsync(descriptor)
                os.rename("disposal.part", "disposal.json", src_dir_fd=directory, dst_dir_fd=directory)
                os.fsync(directory)
            with self.store.files.leaf(directory, "disposal.json") as descriptor:
                if os.fstat(descriptor).st_size != len(marker) or os.read(descriptor, MAX_MARKER + 1) != marker:
                    raise StoreError(Code.INTEGRITY)
                os.fsync(descriptor)
            os.fsync(directory)
            if "original.eml" in names:
                if row[6] == "deleted":
                    raise StoreError(Code.RECOVERY)
                self._unlink_original(directory, metadata)
            os.fsync(directory)
            if intent[1] != "complete":
                self.store.database.capacity(connection)
                with self.store.database.transaction(connection):
                    connection.execute(
                        "UPDATE objects SET phase='deleted',charged=charged-length WHERE id=? AND phase='deleting'",
                        (object_id,),
                    )
                    connection.execute("UPDATE disposals SET phase='complete' WHERE object_id=?", (object_id,))
        finally:
            os.close(directory)

    def _unlink_original(self, directory, metadata):
        with self.store.files.leaf(directory, "original.eml") as descriptor:
            digest = hashlib.sha256()
            size = 0
            while data := os.read(descriptor, CHUNK):
                size += len(data)
                if size > metadata["length"]:
                    raise StoreError(Code.INTEGRITY)
                digest.update(data)
            if size != metadata["length"] or digest.hexdigest() != metadata["digest"]:
                raise StoreError(Code.INTEGRITY)
            opened = os.fstat(descriptor)
            target = os.stat("original.eml", dir_fd=directory, follow_symlinks=False)
            if (opened.st_dev, opened.st_ino) != (target.st_dev, target.st_ino):
                raise StoreError(Code.INTEGRITY)
            os.unlink("original.eml", dir_fd=directory)

    @staticmethod
    def _generation(metadata, expected):
        if type(metadata.get("generation")) is not int or not 0 <= metadata["generation"] <= expected["generation"]:
            raise StoreError(Code.RECOVERY)
