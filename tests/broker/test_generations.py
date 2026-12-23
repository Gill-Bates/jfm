#
# tests/broker/test_generations.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Staging rules, data-only generations, atomic activation, idempotency and recovery (BR3-BR6, BR8)."""

import json
import os
import shutil
import sqlite3

import pytest
from conftest import DATA, check, sha
from jfm_broker.protocol import Operation, Request


def install(broker, params, key=None):
    return broker.call("generation.install", params, key)


def code(reply):
    return reply["error"]["code"]


@pytest.mark.parametrize("engine", ["dovecot", "kumomta", "rspamd"])
def test_install_activates_and_reads_back(broker, engine):
    params = broker.stage(engine)
    reply = install(broker, params)
    check.assertEqual(reply["status"], "succeeded", reply)
    check.assertEqual(reply["result"]["manifest_digest"], params["artifact"]["digest"])
    observed = broker.call("generation.observe", {"engine": engine})["result"]
    check.assertEqual(observed["generation"], 1)
    current = broker.config.projection_root / engine / "current"
    check.assertEqual(current.stat().st_mode & 0o027, 0)
    files = list(current.iterdir())
    check.assertTrue(files, "An active generation must contain its installed files")
    check.assertTrue(all(path.stat().st_mode & 0o137 == 0 for path in files))


def test_database_is_built_by_the_broker(broker):
    install(broker, broker.stage())
    database = broker.config.projection_root / "dovecot" / "current" / "users.sqlite"
    with sqlite3.connect(f"file:{database}?mode=ro", uri=True) as connection:
        check.assertEqual(connection.execute("SELECT address FROM users").fetchall(), [("user@example.test",)])


def test_stale_expectation_and_old_generation_conflict(broker):
    install(broker, broker.stage())
    check.assertEqual(code(install(broker, broker.stage())), "generation_conflict")
    params = broker.stage(generation=3)
    check.assertEqual(code(install(broker, params)), "generation_conflict")


def test_old_generations_are_pruned(broker):
    for number in range(1, 6):
        check.assertEqual(install(broker, broker.stage(generation=number))["status"], "succeeded")
    generations = broker.config.projection_root / "dovecot" / "generations"
    check.assertEqual(sorted(path.name for path in generations.iterdir()), ["3", "4", "5"])


def test_orphans_above_the_active_generation_never_displace_it(broker):
    generations = broker.config.projection_root / "dovecot" / "generations"
    for number in (10, 11, 12):
        (generations / str(number)).mkdir()
    check.assertEqual(install(broker, broker.stage())["status"], "succeeded")
    check.assertEqual(sorted(path.name for path in generations.iterdir()), ["1"])


def artifact(broker, params):
    return broker.staging / params["artifact"]["artifact_id"]


def symlink_file(directory):
    (directory / "users.json").rename(directory.parent / "real.json")
    (directory / "users.json").symlink_to(directory.parent / "real.json")


def hard_link(directory):
    os.link(directory / "users.json", directory.parent / "second-link")


def fifo(directory):
    (directory / "users.json").unlink()
    os.mkfifo(directory / "users.json", 0o600)


def foreign_writable_file(directory):
    (directory / "users.json").chmod(0o622)


def foreign_writable_directory(directory):
    directory.chmod(0o770)


def writable_staging_root(directory):
    directory.parent.chmod(0o777)


def symlink_directory(directory):
    directory.rename(directory.parent / "moved")
    directory.symlink_to(directory.parent / "moved")


def changed_after_digest(directory):
    path = directory / "users.json"
    path.write_bytes(path.read_bytes().replace(b"1024", b"9999"))


def changed_manifest(directory):
    path = directory / "manifest.json"
    path.write_bytes(path.read_bytes() + b" ")


def oversized(directory):
    os.truncate(directory / "users.json", 9 * 1024 * 1024)


@pytest.mark.parametrize(
    "attack",
    [
        symlink_file,
        hard_link,
        fifo,
        foreign_writable_file,
        foreign_writable_directory,
        writable_staging_root,
        symlink_directory,
        changed_after_digest,
        changed_manifest,
        oversized,
    ],
)
def test_unsafe_artifacts_are_rejected(broker, attack):
    params = broker.stage()
    attack(artifact(broker, params))
    check.assertEqual(code(install(broker, params)), "artifact_rejected")
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["result"]["generation"], 0)


def rewrite_manifest(broker, params, change):
    path = artifact(broker, params) / "manifest.json"
    manifest = json.loads(path.read_bytes())
    change(manifest)
    path.write_bytes(json.dumps(manifest).encode())
    params["artifact"]["digest"] = sha(path.read_bytes())


def test_traversal_in_manifest_is_rejected(broker):
    params = broker.stage()
    rewrite_manifest(broker, params, lambda m: m["files"][0].update(path="../users.json"))
    check.assertEqual(code(install(broker, params)), "artifact_rejected")


@pytest.mark.parametrize("name", ["policy.lua", "dovecot.conf", "filter.sieve", "users.sqlite", "other.json"])
def test_code_and_unknown_files_are_rejected(broker, name):
    params = broker.stage(data={**DATA["dovecot"], name: {}})
    check.assertEqual(code(install(broker, params)), "validation_failed")
    params = broker.stage()
    (artifact(broker, params) / name).write_bytes(b"x")
    check.assertEqual(code(install(broker, params)), "validation_failed")


@pytest.mark.parametrize("field", ["uid", "home", "mail_path", "program"])
def test_identity_path_and_program_fields_are_rejected(broker, field):
    user = DATA["dovecot"]["users.json"]["users"][0] | {field: "x"}
    check.assertEqual(code(install(broker, broker.stage(data={"users.json": {"users": [user]}}))), "validation_failed")


def test_duplicate_rows_are_rejected(broker):
    user = DATA["dovecot"]["users.json"]["users"][0]
    reply = install(broker, broker.stage(data={"users.json": {"users": [user, user]}}))
    check.assertEqual(code(reply), "validation_failed")


def test_same_key_replays_and_other_parameters_conflict(broker):
    params = broker.stage()
    first = install(broker, params, "key-1")
    shutil.rmtree(artifact(broker, params))
    check.assertEqual(install(broker, params, "key-1"), first)
    check.assertEqual(code(install(broker, broker.stage(generation=2), "key-1")), "idempotency_conflict")


def test_keys_and_operation_ids_are_private_to_a_uid(broker):
    first = install(broker, broker.stage(), "key-1")
    lookup = Request("r2", Operation.OPERATION_GET, 1000, {"operation_id": first["operation_id"]})
    dispatcher = broker.server.dispatcher
    check.assertEqual(dispatcher.handle(broker.config.cert_uid, lookup).error.code, "not_found")
    check.assertEqual(dispatcher.handle(broker.config.admin_uid, lookup).result, first["result"])


def test_full_journal_replays_existing_key_but_denies_new_mutation(broker, monkeypatch):
    monkeypatch.setattr("jfm_broker.journal.MAX_RECORDS_PER_UID", 1)
    params = broker.stage()
    first = install(broker, params, "retained")
    check.assertEqual(first["status"], "succeeded")
    next_params = broker.stage(generation=2)
    refused = install(broker, next_params, "new-key")
    check.assertEqual((refused["status"], code(refused)), ("rejected", "busy"))
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["result"]["generation"], 1)
    broker.restart()
    shutil.rmtree(artifact(broker, params))
    check.assertEqual(install(broker, params, "retained"), first)
    check.assertEqual(broker.call("operation.get", {"operation_id": first["operation_id"]})["result"], first["result"])
    check.assertEqual(code(install(broker, next_params, "retained")), "idempotency_conflict")


class Killed(BaseException):
    pass


def kill(*_args: object) -> None:
    raise Killed


@pytest.mark.parametrize(
    ("step", "status"),
    [("jfm_broker.generations.write_new", "failed"), ("jfm_broker.generations.Generations.observe", "succeeded")],
)
def test_kill_during_install_is_resolved_by_observation(broker, monkeypatch, step, status):
    params = broker.stage()
    request = Request("r1", Operation.GENERATION_INSTALL, 15000, params, "key-1")
    monkeypatch.setattr(step, kill)
    with pytest.raises(Killed):
        broker.server.dispatcher.handle(broker.config.manager_uid, request)
    monkeypatch.undo()
    broker.restart()
    reply = install(broker, params, "key-1")
    check.assertEqual(reply["status"], status, reply)
    check.assertFalse(list((broker.config.projection_root / "dovecot" / "generations").glob(".tmp-*")))


def test_tampered_active_generation_is_not_reported_as_effective(broker):
    install(broker, broker.stage())
    (broker.config.projection_root / "dovecot" / "current" / "users.sqlite").write_bytes(b"x")
    reply = broker.call("generation.observe", {"engine": "dovecot"})
    check.assertEqual((reply["status"], code(reply)), ("failed", "outcome_unknown"))
