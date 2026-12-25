#!/usr/bin/env python3
#
# tests/quarantine/test_release.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import io
import multiprocessing
import os
import signal
import sqlite3
import threading
from dataclasses import replace

import pytest

from app.quarantine.content import Content
from app.quarantine.models import Code, State, StoreError
from app.quarantine.release_models import (
    MAX_RELEASE_ATTEMPTS,
    ClaimRequest,
    ObjectRef,
    Outcome,
    Query,
    ReleaseReceipt,
    ReleaseRequest,
    RequestState,
)
from tests.quarantine.test_store import DATA, check, command, fixture_store

ACTIONS = frozenset({"ingest", "read", "maintain", "release_decide", "release_claim", "release_settle"})


def release(store, session):
    batch = store.ingest(session, command("first", "second"), io.BytesIO(DATA))
    ref = ObjectRef("tenant", batch.object_id, "first")
    request = store.request_release(session, ReleaseRequest(ref, "request"))
    claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
    return ref, request, claim


def test_request_claim_positive_settlement_and_replay(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        check(store.get(session, ref).state == State.RELEASE_REQUESTED)
        check(
            store.request_release(session, ReleaseRequest(ref, "request"))
            == replace(request, state=RequestState.CLAIMED)
        )
        check(store.claim_release(session, ClaimRequest(ref, request.request_id, "claim")) == claim)
        with store.open_claimed_original(session, claim) as content:
            check(content.read() == DATA)
        receipt = ReleaseReceipt(claim, "receipt", Outcome.ACCEPTED, "kumo-synthetic")
        result = store.settle_release(session, receipt)
        check(result.state == RequestState.RELEASED)
        check(store.settle_release(session, receipt) == result)
        check(store.get(session, ref).state == State.RELEASED)
        check(store.get(session, replace(ref, recipient="second")).state == State.HELD)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)
        with pytest.raises(StoreError):
            store.claim_release(session, ClaimRequest(ref, request.request_id, "different"))


@pytest.mark.parametrize("outcome", [Outcome.REJECTED, Outcome.CANCELLED_BEFORE_SEND])
def test_definite_negative_permits_new_claim(tmp_path, outcome):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        check(store.settle_release(session, ReleaseReceipt(claim, "negative", outcome)).state == RequestState.NEGATIVE)
        check(store.get(session, ref).state == State.RELEASE_REQUESTED)
        next_claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "next"))
        check(next_claim.attempt_id != claim.attempt_id and next_claim.nonce != claim.nonce)
        with pytest.raises(StoreError):
            store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.ACCEPTED, "late-acceptance"))


def test_uncertain_result_blocks_new_send_but_accepts_matching_late_receipt(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        check(
            store.settle_release(session, ReleaseReceipt(claim, "unknown", Outcome.UNKNOWN)).state
            == RequestState.UNCERTAIN
        )
        check(store.get(session, ref).state == State.ERROR)
        with pytest.raises(StoreError):
            store.claim_release(session, ClaimRequest(ref, request.request_id, "new"))
        check(
            store.settle_release(session, ReleaseReceipt(claim, "confirmed", Outcome.ACCEPTED, "acceptance")).state
            == RequestState.RELEASED
        )


def test_expired_claim_is_uncertain_never_automatically_reclaimed(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        monkeypatch.setattr("app.quarantine.releases.time.time", lambda: claim.deadline)
        with pytest.raises(StoreError) as error:
            store.claim_release(session, ClaimRequest(ref, request.request_id, "new"))
        check(error.value.code == Code.RELEASE_UNCERTAIN)
        check(store.get(session, ref).state == State.ERROR)
        with pytest.raises(StoreError):
            store.open_claimed_original(session, claim)
        check(
            store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.ACCEPTED, "accepted")).state
            == RequestState.RELEASED
        )


@pytest.mark.parametrize("field", ["nonce", "digest", "generation", "owner", "recipient", "attempt_id"])
def test_unmatched_receipt_has_no_state_or_usage_effect(tmp_path, field):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, _, claim = release(store, session)
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            before = connection.execute("SELECT charged FROM objects").fetchall()
            if field == "recipient":
                bad = replace(claim, ref=replace(ref, recipient="second"))
            else:
                value = (
                    claim.generation + 1
                    if field == "generation"
                    else "0" * 64
                    if field in ("nonce", "digest")
                    else "wrong"
                )
                bad = replace(claim, **{field: value})
            with pytest.raises(StoreError):
                store.settle_release(session, ReleaseReceipt(bad, "bad", Outcome.ACCEPTED, "acceptance"))
            check(store.get(session, ref).state == State.RELEASE_REQUESTED)
            check(connection.execute("SELECT charged FROM objects").fetchall() == before)
            check(connection.execute("SELECT count(*) FROM release_receipts").fetchone()[0] == 0)
        finally:
            connection.close()


def test_receipt_conflict_and_stale_generation_denied(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, _, claim = release(store, session)
        store.settle_release(session, ReleaseReceipt(claim, "same", Outcome.UNKNOWN))
        with pytest.raises(StoreError):
            store.settle_release(session, ReleaseReceipt(claim, "same", Outcome.ACCEPTED, "accepted"))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        try:
            connection.execute("UPDATE store_state SET generation=generation+1")
            connection.commit()
        finally:
            connection.close()
        with pytest.raises(StoreError):
            store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.ACCEPTED, "accepted"))
        check(store.get(session, ref).state == State.ERROR)


def test_release_authority_not_implied_by_read_or_ingest(tmp_path):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", result.object_id, "recipient")
        with pytest.raises(StoreError) as error:
            store.request_release(session, ReleaseRequest(ref, "request"))
        check(error.value.code == Code.DENIED)
        check(store.get(session, ref).state == State.HELD)


def test_queries_are_bounded_recipient_scoped_and_keyset_paginated(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, policy, *_):
        result = store.ingest(session, command("a", "b", "c"), io.BytesIO(DATA))
        page = store.list(session, Query("tenant", limit=2))
        check([item.ref.recipient for item in page.holds] == ["a", "b"])
        second = store.list(session, Query("tenant", limit=2, after=page.next_after))
        check([item.ref.recipient for item in second.holds] == ["c"] and second.next_after is None)
        for ref in (ObjectRef("foreign", result.object_id, "a"), ObjectRef("tenant", "absent", "a")):
            with pytest.raises(StoreError) as error:
                store.get(session, ref)
            check(error.value.code == Code.DENIED)
        check(store.list(session, Query("tenant", state=State.RELEASED)).holds == ())
        check(policy is store.callers)


def test_claim_worker_is_fenced_to_its_issued_session(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, policy, listener, client):
        _, _, claim = release(store, session)
        client2 = type(client)(client.family)
        try:
            client2.connect(listener.getsockname())
            accepted, _ = listener.accept()
            with accepted:
                other_session = policy.register_accepted(listener, accepted)
                with pytest.raises(StoreError):
                    store.open_claimed_original(other_session, claim)
        finally:
            client2.close()


def killed_release(tmp_path, stage):
    with fixture_store(tmp_path, root="release", actions=ACTIONS) as (store, session, *_):
        batch = store.ingest(session, command("first", "second"), io.BytesIO(DATA))
        ref = ObjectRef("tenant", batch.object_id, "first")
        with pytest.MonkeyPatch.context() as patch:
            original = store.database.checkpoint

            def checkpoint(connection):
                original(connection)
                row = connection.execute("SELECT state FROM release_requests").fetchone()
                if row and row[0] == stage:
                    os.kill(os.getpid(), signal.SIGKILL)

            patch.setattr(store.database, "checkpoint", checkpoint)
            request = store.request_release(session, ReleaseRequest(ref, "request"))
            claim = store.claim_release(session, ClaimRequest(ref, request.request_id, "claim"))
            store.settle_release(session, ReleaseReceipt(claim, "receipt", Outcome.ACCEPTED, "accepted"))


@pytest.mark.parametrize("stage", ["requested", "claimed", "released"])
def test_process_kill_after_release_commits_keeps_disposition_and_original(tmp_path, stage):
    process = multiprocessing.get_context("fork").Process(target=killed_release, args=(tmp_path, stage))
    process.start()
    try:
        process.join(5)
        check(not process.is_alive() and process.exitcode == -signal.SIGKILL)
    finally:
        if process.is_alive():
            process.kill()
            process.join(2)
    (tmp_path / "release.sock").unlink()
    with fixture_store(tmp_path, root="release", actions=ACTIONS) as (store, session, *_):
        state = State.RELEASED if stage == "released" else State.RELEASE_REQUESTED
        rows = store.list(session, Query("tenant", state=state)).holds
        check(len(rows) == 1 and rows[0].ref.recipient == "first")
        check((tmp_path / "release/objects" / rows[0].ref.object_id / "original.eml").read_bytes() == DATA)
        request = store.request_release(session, ReleaseRequest(rows[0].ref, "request"))
        if stage == "requested":
            check(
                store.claim_release(session, ClaimRequest(rows[0].ref, request.request_id, "claim")).ref == rows[0].ref
            )
        else:
            with pytest.raises(StoreError):
                store.claim_release(session, ClaimRequest(rows[0].ref, request.request_id, "another"))


def test_recipient_scope_applies_to_queries_release_and_receipts(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=ACTIONS, recipients=frozenset({"second"})) as (store, session, *_):
        check([row.ref.recipient for row in store.list(session, Query("tenant")).holds] == ["second"])
        calls = (
            lambda: store.get(session, ref),
            lambda: store.request_release(session, ReleaseRequest(ref, "request")),
            lambda: store.claim_release(session, ClaimRequest(ref, request.request_id, "claim")),
            lambda: store.settle_release(session, ReleaseReceipt(claim, "accepted", Outcome.ACCEPTED, "accepted")),
            lambda: store.open_claimed_original(session, claim),
        )
        for call in calls:
            with pytest.raises(StoreError) as error:
                call()
            check(error.value.code == Code.DENIED)


def test_attempt_capacity_prevents_unbounded_retry_rows(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        for index in range(MAX_RELEASE_ATTEMPTS):
            if index:
                claim = store.claim_release(session, ClaimRequest(ref, request.request_id, f"claim{index}"))
            store.settle_release(session, ReleaseReceipt(claim, f"negative{index}", Outcome.CANCELLED_BEFORE_SEND))
        with pytest.raises(StoreError) as error:
            store.claim_release(session, ClaimRequest(ref, request.request_id, "overrun"))
        check(error.value.code == Code.LIMIT)
        check(store.get(session, ref).state == State.RELEASE_REQUESTED)


@pytest.mark.parametrize("action", ["release_decide", "release_claim"])
def test_decision_and_claim_roles_cannot_settle_receipts(tmp_path, action):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, _, claim = release(store, session)
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=frozenset({"read", action})) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.settle_release(session, ReleaseReceipt(claim, "accepted", Outcome.ACCEPTED, "accepted"))
        check(error.value.code == Code.DENIED)
        check(store.get(session, ref).state == State.RELEASE_REQUESTED)


def test_revoked_worker_cannot_continue_reading_claimed_original(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, policy, *_):
        _, _, claim = release(store, session)
        with store.open_claimed_original(session, claim) as content:
            policy.revoke(session)
            with pytest.raises(StoreError) as error:
                content.read()
            check(error.value.code == Code.DENIED)


def test_restart_reconciles_expired_claim_without_resend(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
    (tmp_path / "store.sock").unlink()
    monkeypatch.setattr("app.quarantine.releases.time.time", lambda: claim.deadline)
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        check(store.get(session, ref).state == State.ERROR)
        with pytest.raises(StoreError):
            store.claim_release(session, ClaimRequest(ref, request.request_id, "new"))
        check(
            store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.ACCEPTED, "acceptance")).state
            == RequestState.RELEASED
        )


def test_claim_clock_rollback_does_not_extend_retry_deadline(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        monkeypatch.setattr("app.quarantine.releases.time.time", lambda: 0)
        check(store.claim_release(session, ClaimRequest(ref, request.request_id, "claim")) == claim)
        check(claim.deadline > 0)


def test_two_claim_workers_never_receive_distinct_live_attempts(tmp_path):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        batch = store.ingest(session, command(), io.BytesIO(DATA))
        ref = ObjectRef("tenant", batch.object_id, "recipient")
        request = store.request_release(session, ReleaseRequest(ref, "request"))
        barrier = threading.Barrier(2)
        outcomes = []

        def claim(key):
            barrier.wait(timeout=2)
            try:
                outcomes.append(store.claim_release(session, ClaimRequest(ref, request.request_id, key)))
            except StoreError as error:
                outcomes.append(error.code)

        threads = [threading.Thread(target=claim, args=(key,)) for key in ("one", "two")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(5)
            check(not thread.is_alive())
        check(sum(not isinstance(result, Code) for result in outcomes) == 1)
        check(Code.CONFLICT in outcomes)


@pytest.mark.parametrize("outcome", [Outcome.REJECTED, Outcome.CANCELLED_BEFORE_SEND])
def test_unknown_receipt_cannot_be_cleared_by_later_negative(tmp_path, outcome):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        original = (tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes()
        store.settle_release(session, ReleaseReceipt(claim, "unknown", Outcome.UNKNOWN))
        check(store.settle_release(session, ReleaseReceipt(claim, "negative", outcome)).state == RequestState.UNCERTAIN)
        check(store.get(session, ref).state == State.ERROR)
        with pytest.raises(StoreError):
            store.claim_release(session, ClaimRequest(ref, request.request_id, "retry"))
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == original)
        check(
            store.settle_release(session, ReleaseReceipt(claim, "positive", Outcome.ACCEPTED, "accepted")).state
            == RequestState.RELEASED
        )


@pytest.mark.parametrize("reopen", [False, True])
def test_expired_negative_receipt_never_reenables_claim(tmp_path, monkeypatch, reopen):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        ref, request, claim = release(store, session)
        monkeypatch.setattr("app.quarantine.releases.time.time", lambda: claim.deadline + 0.01)
        if not reopen:
            check(
                store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.REJECTED)).state
                == RequestState.UNCERTAIN
            )
            with pytest.raises(StoreError):
                store.claim_release(session, ClaimRequest(ref, request.request_id, "retry"))
            check(store.get(session, ref).state == State.ERROR)
            return
    (tmp_path / "store.sock").unlink()
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        check(
            store.settle_release(session, ReleaseReceipt(claim, "late", Outcome.REJECTED)).state
            == RequestState.UNCERTAIN
        )
        with pytest.raises(StoreError):
            store.claim_release(session, ClaimRequest(ref, request.request_id, "retry"))
        check(store.get(session, ref).state == State.ERROR)
        check((tmp_path / "store/objects" / ref.object_id / "original.eml").read_bytes() == DATA)


def test_claimed_read_fractional_deadline_cannot_be_extended(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        _, _, claim = release(store, session)
        clock = [100.0]
        monkeypatch.setattr("app.quarantine.store.time.time", lambda: claim.deadline - 0.25)
        monkeypatch.setattr("app.quarantine.content.time.monotonic", lambda: clock[0])
        with store.open_claimed_original(session, claim) as content:
            clock[0] += 0.3
            with pytest.raises(StoreError) as error:
                content.read()
            check(error.value.code in (Code.EXPIRED, Code.DENIED))


def test_claimed_read_setup_consumes_remaining_lease(tmp_path, monkeypatch):
    with fixture_store(tmp_path, actions=ACTIONS) as (store, session, *_):
        _, _, claim = release(store, session)
        clock = [100.0]
        monkeypatch.setattr("app.quarantine.store.time.time", lambda: claim.deadline - 0.25)
        monkeypatch.setattr("app.quarantine.content.time.monotonic", lambda: clock[0])
        original_init = Content.__init__

        def delayed_init(self, *args, **kwargs):
            clock[0] += 0.3
            original_init(self, *args, **kwargs)

        monkeypatch.setattr(Content, "__init__", delayed_init)
        with pytest.raises(StoreError) as error:
            store.open_claimed_original(session, claim)
        check(error.value.code in (Code.EXPIRED, Code.DENIED))
