#!/usr/bin/env python3
#
# app/quarantine/releases.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import secrets
import sqlite3
import time
from contextlib import contextmanager

from .models import Code, State, StoreError
from .release_models import (
    MAX_PAGE,
    MAX_RECEIPTS,
    MAX_RELEASE_ATTEMPTS,
    ClaimRequest,
    HoldView,
    ObjectRef,
    Outcome,
    Page,
    Query,
    ReleaseClaim,
    ReleaseReceipt,
    ReleaseRequest,
    RequestResult,
    RequestState,
)


class Releases:
    def __init__(self, store, exclusive, check_accounting, verify):
        self.store = store
        self.exclusive = exclusive
        self.check_accounting = check_accounting
        self.verify = verify

    @contextmanager
    def _write(self, session, action, ref):
        self.store.callers.require(session, action, ref.tenant, ref.recipient)
        try:
            with self.exclusive(), self.store.database.opened() as connection:
                self.check_accounting(connection)
                yield connection
        except OSError, sqlite3.Error, ValueError:
            raise StoreError(Code.UNAVAILABLE) from None

    @staticmethod
    def _hold(connection, ref):
        row = connection.execute(
            """SELECT h.state,o.length,o.digest,h.expires,o.phase
            FROM holds h JOIN objects o ON o.id=h.object_id WHERE h.tenant=? AND h.object_id=? AND h.recipient=?""",
            (ref.tenant, ref.object_id, ref.recipient),
        ).fetchone()
        if row is None:
            raise StoreError(Code.DENIED)
        return row

    def get(self, session, ref: ObjectRef) -> HoldView:
        if not isinstance(ref, ObjectRef):
            raise StoreError(Code.INVALID)
        self.store.callers.require(session, "read", ref.tenant, ref.recipient)
        with self.exclusive(), self.store.database.opened(read_only=True) as connection:
            row = self._hold(connection, ref)
        return HoldView(ref, State(row[0]), *row[1:4])

    def list(self, session, query: Query) -> Page:
        if not isinstance(query, Query):
            raise StoreError(Code.INVALID)
        _, permitted = self.store.callers.scope(session, "read", query.tenant)
        sql = """SELECT h.object_id,h.recipient,h.state,o.length,o.digest,h.expires FROM holds h
            JOIN objects o ON o.id=h.object_id WHERE h.tenant=?"""
        values = [query.tenant]
        if query.after is not None:
            sql += " AND (h.object_id,h.recipient)>(?,?)"
            values.extend(query.after)
        if query.state is not None:
            sql += " AND h.state=?"
            values.append(query.state.value)
        if permitted is not None:
            if not permitted:
                sql += " AND 0"
            else:
                sql += " AND h.recipient IN (" + ",".join("?" for _ in permitted) + ")"
                values.extend(sorted(permitted))
        sql += " ORDER BY h.object_id,h.recipient LIMIT ?"
        values.append(min(query.limit, MAX_PAGE) + 1)
        with self.exclusive(), self.store.database.opened(read_only=True) as connection:
            rows = connection.execute(sql, values).fetchall()
        page = tuple(
            HoldView(ObjectRef(query.tenant, row[0], row[1]), State(row[2]), *row[3:]) for row in rows[: query.limit]
        )
        cursor = (page[-1].ref.object_id, page[-1].ref.recipient) if len(rows) > query.limit else None
        return Page(page, cursor)

    def _reserve(self, connection, ref):
        limits = self.store.limits
        self.store.database.capacity(connection, new_records=1)
        total, tenant = connection.execute(
            """SELECT COALESCE(sum(charged),0),
            COALESCE(sum(CASE WHEN tenant=? THEN charged ELSE 0 END),0) FROM objects""",
            (ref.tenant,),
        ).fetchone()
        if (
            total + limits.lifecycle_bytes + limits.metadata_bytes > limits.global_bytes * 95 // 100
            or tenant + limits.lifecycle_bytes > limits.tenant_bytes * 95 // 100
        ):
            raise StoreError(Code.LIMIT)

    def _verified(self, connection, ref):
        row = connection.execute(
            "SELECT tenant,producer,epoch,queue_id,length,digest FROM objects WHERE id=?", (ref.object_id,)
        ).fetchone()
        identity = connection.execute("SELECT identity FROM store_state WHERE id=1").fetchone()[0]
        self.verify(ref.object_id, row, identity)

    def request(self, session, command: ReleaseRequest) -> RequestResult:
        if not isinstance(command, ReleaseRequest):
            raise StoreError(Code.INVALID)
        ref = command.ref
        with self._write(session, "release_decide", ref) as connection:
            hold = self._hold(connection, ref)
            previous = connection.execute(
                """SELECT id,state FROM release_requests
                WHERE object_id=? AND recipient=? AND request_key=?""",
                (ref.object_id, ref.recipient, command.key),
            ).fetchone()
            if previous:
                return RequestResult(previous[0], RequestState(previous[1]))
            if hold[0] not in ("held", "release_requested") or hold[4] != "ready":
                raise StoreError(Code.CONFLICT)
            if connection.execute(
                "SELECT 1 FROM release_requests WHERE object_id=? AND recipient=? AND state<>'negative'",
                (ref.object_id, ref.recipient),
            ).fetchone():
                raise StoreError(Code.CONFLICT)
            count = connection.execute(
                "SELECT count(*) FROM release_requests WHERE object_id=? AND recipient=?",
                (ref.object_id, ref.recipient),
            ).fetchone()[0]
            if count >= MAX_RELEASE_ATTEMPTS:
                raise StoreError(Code.LIMIT)
            self._verified(connection, ref)
            self._reserve(connection, ref)
            request_id = secrets.token_hex(16)
            with self.store.database.transaction(connection):
                connection.execute(
                    "INSERT INTO release_requests VALUES(?,?,?,?,?,'requested')",
                    (request_id, ref.tenant, ref.object_id, ref.recipient, command.key),
                )
                connection.execute(
                    "UPDATE holds SET state='release_requested' WHERE object_id=? AND recipient=?",
                    (ref.object_id, ref.recipient),
                )
                connection.execute(
                    "UPDATE objects SET charged=charged+? WHERE id=?",
                    (self.store.limits.lifecycle_bytes, ref.object_id),
                )
        return RequestResult(request_id, RequestState.REQUESTED)

    @staticmethod
    def _claim(row, ref) -> ReleaseClaim:
        return ReleaseClaim(ref, row[1], row[4], row[0], row[5], row[6], row[7], row[8], row[10], row[9])

    def _expire(self, connection, ref, now) -> bool:
        expired = connection.execute(
            """SELECT id,request_id FROM release_attempts
            WHERE object_id=? AND recipient=? AND outcome='live' AND deadline<=?""",
            (ref.object_id, ref.recipient, now),
        ).fetchone()
        if expired is None:
            return False
        self.store.database.capacity(connection)
        with self.store.database.transaction(connection):
            connection.execute("UPDATE release_attempts SET outcome='uncertain' WHERE id=?", (expired[0],))
            connection.execute("UPDATE release_requests SET state='uncertain' WHERE id=?", (expired[1],))
            connection.execute(
                "UPDATE holds SET state='error',prior_state='release_requested' WHERE object_id=? AND recipient=?",
                (ref.object_id, ref.recipient),
            )
            connection.execute("UPDATE store_state SET clock=max(clock,?) WHERE id=1", (now,))
        return True

    def reconcile_expired(self, connection) -> tuple[str, ...]:
        high = connection.execute("SELECT clock FROM store_state WHERE id=1").fetchone()[0]
        now = max(high, int(time.time()))
        rows = connection.execute(
            """SELECT r.tenant,a.object_id,a.recipient FROM release_attempts a
            JOIN release_requests r ON r.id=a.request_id WHERE a.outcome='live' AND a.deadline<=? LIMIT ?""",
            (now, self.store.limits.holds + 1),
        ).fetchall()
        if len(rows) > self.store.limits.holds:
            raise StoreError(Code.LIMIT)
        for tenant, object_id, recipient in rows:
            self._expire(connection, ObjectRef(tenant, object_id, recipient), now)
        return tuple(row[1] for row in rows)

    def claim(self, session, command: ClaimRequest) -> ReleaseClaim:
        if not isinstance(command, ClaimRequest):
            raise StoreError(Code.INVALID)
        ref = command.ref
        uncertain = False
        with self._write(session, "release_claim", ref) as connection:
            hold = self._hold(connection, ref)
            requested = connection.execute(
                """SELECT state FROM release_requests WHERE id=? AND tenant=?
                AND object_id=? AND recipient=?""",
                (command.request_id, ref.tenant, ref.object_id, ref.recipient),
            ).fetchone()
            if requested is None:
                raise StoreError(Code.DENIED)
            owner, _ = self.store.callers.scope(session, "release_claim", ref.tenant)
            store_id, generation, high = connection.execute(
                "SELECT identity,generation,clock FROM store_state"
            ).fetchone()
            now = max(int(time.time()), high)
            uncertain = self._expire(connection, ref, now)
            if not uncertain:
                prior = connection.execute(
                    "SELECT * FROM release_attempts WHERE request_id=? AND claim_key=?",
                    (command.request_id, command.key),
                ).fetchone()
                if prior:
                    claim = self._claim(prior, ref)
                    if (
                        prior[2:4] != (ref.object_id, ref.recipient)
                        or prior[8] != owner
                        or prior[11] != command.seconds
                        or prior[12] != "live"
                        or prior[5:7] != (store_id, generation)
                    ):
                        raise StoreError(Code.CONFLICT)
                    return claim
                if (
                    hold[0] != "release_requested"
                    or hold[4] != "ready"
                    or requested[0] not in ("requested", "negative")
                ):
                    raise StoreError(Code.CONFLICT)
                if connection.execute(
                    """SELECT 1 FROM release_requests WHERE object_id=? AND recipient=?
                    AND id<>? AND state<>'negative'""",
                    (ref.object_id, ref.recipient, command.request_id),
                ).fetchone():
                    raise StoreError(Code.CONFLICT)
                count = connection.execute(
                    "SELECT count(*) FROM release_attempts WHERE object_id=? AND recipient=?",
                    (ref.object_id, ref.recipient),
                ).fetchone()[0]
                if count >= MAX_RELEASE_ATTEMPTS:
                    raise StoreError(Code.LIMIT)
                self._verified(connection, ref)
                self._reserve(connection, ref)
                claim = ReleaseClaim(
                    ref,
                    command.request_id,
                    command.key,
                    secrets.token_hex(16),
                    store_id,
                    generation,
                    hold[2],
                    owner,
                    now + command.seconds,
                    secrets.token_hex(32),
                )
                with self.store.database.transaction(connection):
                    connection.execute(
                        "INSERT INTO release_attempts VALUES(?,?,?,?,?,?,?,?,?,?,?,?, 'live')",
                        (
                            claim.attempt_id,
                            claim.request_id,
                            ref.object_id,
                            ref.recipient,
                            claim.key,
                            claim.store_id,
                            claim.generation,
                            claim.digest,
                            claim.owner,
                            claim.nonce,
                            claim.deadline,
                            command.seconds,
                        ),
                    )
                    connection.execute("UPDATE release_requests SET state='claimed' WHERE id=?", (claim.request_id,))
                    connection.execute(
                        "UPDATE objects SET charged=charged+? WHERE id=?",
                        (self.store.limits.lifecycle_bytes, ref.object_id),
                    )
                    connection.execute("UPDATE store_state SET clock=? WHERE id=1", (now,))
        if uncertain:
            raise StoreError(Code.RELEASE_UNCERTAIN)
        return claim

    def matched(self, connection, claim):
        row = connection.execute("SELECT * FROM release_attempts WHERE id=?", (claim.attempt_id,)).fetchone()
        generation = connection.execute("SELECT identity,generation FROM store_state").fetchone()
        if (
            row is None
            or self._claim(row, claim.ref) != claim
            or row[2:4] != (claim.ref.object_id, claim.ref.recipient)
        ):
            raise StoreError(Code.CONFLICT)
        if generation != (claim.store_id, claim.generation):
            raise StoreError(Code.CONFLICT)
        return row

    def settle(self, session, receipt: ReleaseReceipt) -> RequestResult:
        if not isinstance(receipt, ReleaseReceipt):
            raise StoreError(Code.INVALID)
        claim = receipt.claim
        with self._write(session, "release_settle", claim.ref) as connection:
            hold = self._hold(connection, claim.ref)
            row = self.matched(connection, claim)
            prior = connection.execute(
                "SELECT outcome,acceptance_id FROM release_receipts WHERE attempt_id=? AND receipt_id=?",
                (claim.attempt_id, receipt.receipt_id),
            ).fetchone()
            if prior is not None:
                if prior != (receipt.outcome.value, receipt.acceptance_id):
                    raise StoreError(Code.CONFLICT)
                state = connection.execute(
                    "SELECT state FROM release_requests WHERE id=?", (claim.request_id,)
                ).fetchone()[0]
                return RequestResult(claim.request_id, RequestState(state))
            if (
                row[12] not in ("live", "uncertain")
                or hold[4] != "ready"
                or hold[2] != claim.digest
                or hold[0] not in ("release_requested", "error")
            ):
                raise StoreError(Code.CONFLICT)
            count = connection.execute(
                "SELECT count(*) FROM release_receipts WHERE attempt_id=?", (claim.attempt_id,)
            ).fetchone()[0]
            if count >= MAX_RECEIPTS:
                raise StoreError(Code.LIMIT)
            self._verified(connection, claim.ref)
            self.store.database.capacity(connection)
            high = connection.execute("SELECT clock FROM store_state WHERE id=1").fetchone()[0]
            now = max(time.time(), high)
            uncertain = row[12] == "uncertain" or claim.deadline <= now
            state = (
                RequestState.RELEASED
                if receipt.outcome == Outcome.ACCEPTED
                else RequestState.UNCERTAIN
                if receipt.outcome == Outcome.UNKNOWN or uncertain
                else RequestState.NEGATIVE
            )
            attempt_state = (
                "positive"
                if state == RequestState.RELEASED
                else "uncertain"
                if state == RequestState.UNCERTAIN
                else "negative"
            )
            hold_state = (
                "released"
                if state == RequestState.RELEASED
                else "error"
                if state == RequestState.UNCERTAIN
                else "release_requested"
            )
            with self.store.database.transaction(connection):
                connection.execute(
                    "INSERT INTO release_receipts VALUES(?,?,?,?)",
                    (claim.attempt_id, receipt.receipt_id, receipt.outcome.value, receipt.acceptance_id),
                )
                connection.execute(
                    "UPDATE release_attempts SET outcome=? WHERE id=?", (attempt_state, claim.attempt_id)
                )
                connection.execute("UPDATE release_requests SET state=? WHERE id=?", (state.value, claim.request_id))
                connection.execute(
                    "UPDATE holds SET state=?,prior_state='release_requested' WHERE object_id=? AND recipient=?",
                    (hold_state, claim.ref.object_id, claim.ref.recipient),
                )
                connection.execute("UPDATE store_state SET clock=max(clock,?) WHERE id=1", (int(now),))
        return RequestResult(claim.request_id, state)
