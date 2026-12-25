#!/usr/bin/env python3
#
# tests/quarantine/test_ingest_access.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

import io
import sqlite3

import pytest

from app.quarantine.models import Code, StoreError
from tests.quarantine.test_store import DATA, check, command, fixture_store


@pytest.mark.parametrize("recipients", [("forbidden",), ("allowed", "forbidden"), ("forbidden", "allowed")])
def test_scoped_ingest_denies_complete_batch_before_lookup_or_stream(tmp_path, monkeypatch, recipients):
    with fixture_store(tmp_path, recipients=frozenset({"allowed"})) as (store, session, *_):
        access = []
        original_opened = store.database.opened

        def observe_open(*args, **kwargs):
            access.append("database")
            return original_opened(*args, **kwargs)

        class Observed(io.BytesIO):
            def read(self, size=-1):
                access.append("stream")
                return super().read(size)

        monkeypatch.setattr(store.database, "opened", observe_open)
        with pytest.raises(StoreError) as error:
            store.ingest(session, command(*recipients), Observed(DATA))
        check(error.value.code == Code.DENIED)
        check(not access)
        check(not list((tmp_path / "store/objects").iterdir()))
        connection = sqlite3.connect(tmp_path / "store/metadata.sqlite")
        check(connection.execute("SELECT count(*) FROM objects").fetchone()[0] == 0)
        check(connection.execute("SELECT count(*) FROM holds").fetchone()[0] == 0)
        connection.close()
        check(store.ingest(session, command("allowed"), io.BytesIO(DATA)).held)


@pytest.mark.parametrize("recipients", [("forbidden",), ("allowed", "forbidden"), ("forbidden", "novel")])
def test_scoped_duplicate_ingest_never_reveals_forbidden_disposition(tmp_path, monkeypatch, recipients):
    with fixture_store(tmp_path) as (store, session, *_):
        result = store.ingest(session, command("allowed", "forbidden"), io.BytesIO(DATA))
    (tmp_path / "store.sock").unlink()
    root = tmp_path / "store"
    with fixture_store(tmp_path, recipients=frozenset({"allowed", "novel"})) as (store, session, *_):
        connection = sqlite3.connect(root / "metadata.sqlite")
        before = (
            connection.execute("SELECT * FROM objects").fetchall(),
            connection.execute("SELECT * FROM holds").fetchall(),
        )
        connection.close()
        original_opened = store.database.opened
        access = []

        def observe(*args, **kwargs):
            access.append(True)
            return original_opened(*args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(store.database, "opened", observe)
            with pytest.raises(StoreError) as error:
                store.ingest(session, command(*recipients), io.BytesIO(DATA))
            check(error.value.code == Code.DENIED)
            check(not access)
        connection = sqlite3.connect(root / "metadata.sqlite")
        check(
            (
                connection.execute("SELECT * FROM objects").fetchall(),
                connection.execute("SELECT * FROM holds").fetchall(),
            )
            == before
        )
        connection.close()
        allowed = store.ingest(session, command("allowed"), io.BytesIO(DATA))
        check(allowed.held and allowed.object_id == result.object_id)
        check((root / "objects" / result.object_id / "original.eml").read_bytes() == DATA)


def test_empty_ingest_recipient_scope_denies_before_reservation(tmp_path):
    with fixture_store(tmp_path, recipients=frozenset()) as (store, session, *_):
        with pytest.raises(StoreError) as error:
            store.ingest(session, command("recipient"), io.BytesIO(DATA))
        check(error.value.code == Code.DENIED)
        check(not list((tmp_path / "store/objects").iterdir()))
