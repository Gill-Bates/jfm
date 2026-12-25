#!/usr/bin/env python3
#
# tests/broker/test_generations.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Staging rules, data-only generations, atomic activation, idempotency and recovery (BR3-BR6, BR8)."""

import errno
import json
import multiprocessing
import os
import shutil
import signal
import sqlite3
import time
from pathlib import Path

import pytest
from conftest import DATA, check, sha

from app.broker import builder, generations, projections
from app.broker.config import Config
from app.broker.dispatch import Dispatcher
from app.broker.journal import Journal
from app.broker.protocol import Operation, Request


@pytest.fixture(autouse=True)
def current_policy(monkeypatch):
    policy = {
        "domains": [{"tenant_id": "t1", "name": "example.test", "enabled": True}],
        "occupied": [
            {"tenant_id": "t1", "address": "user@example.test", "kind": "mailbox", "receive_state": "ready"},
            {"tenant_id": "t1", "address": "a@example.test", "kind": "alias", "receive_state": "ready"},
        ],
        "recipients": [
            {"tenant_id": "t1", "address": "a@example.test", "targets": ["user@example.test"]},
            {"tenant_id": "t1", "address": "user@example.test", "targets": ["user@example.test"]},
        ],
        "senders": [
            {"tenant_id": "t1", "address": "user@example.test", "mailbox": "user@example.test"},
            {"tenant_id": "t1", "address": "a@example.test", "mailbox": "user@example.test"},
        ],
        "catchalls": [],
        "required_tls_domains": ["example.org"],
        "max_message_bytes": 1000,
    }
    monkeypatch.setitem(DATA, "kumomta", {"policy.json": policy})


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


def test_duplicate_recipient_addresses_do_not_activate_a_generation(broker):
    policy = DATA["kumomta"]["policy.json"]
    first = policy["recipients"][0]
    other = first | {"tenant_id": "other", "targets": ["other@example.test"]}
    params = broker.stage("kumomta", data={"policy.json": policy | {"recipients": [first, other]}})
    check.assertEqual(code(install(broker, params)), "validation_failed")
    check.assertEqual(broker.call("generation.observe", {"engine": "kumomta"})["result"]["generation"], 0)


def test_builder_retains_message_limit_and_rejects_unknown_engine():
    data = DATA["kumomta"]["policy.json"]
    with sqlite3.connect(":memory:") as connection:
        connection.deserialize(builder.build("kumomta", data))
        check.assertEqual(connection.execute("SELECT max_message_bytes FROM policy_settings").fetchall(), [(1000,)])
    with pytest.raises(ValueError):
        builder.build("unknown", data)


def test_recipient_with_multiple_targets_retains_its_single_tenant():
    data = DATA["kumomta"]["policy.json"]
    recipient = data["recipients"][0] | {"targets": ["first@example.test", "second@example.test"]}
    targets = recipient["targets"]
    data = data | {
        "occupied": [data["occupied"][1]]
        + [{"tenant_id": "t1", "address": target, "kind": "mailbox", "receive_state": "ready"} for target in targets],
        "recipients": [recipient] + [{"tenant_id": "t1", "address": target, "targets": [target]} for target in targets],
        "senders": [{"tenant_id": "t1", "address": target, "mailbox": target} for target in targets],
    }
    with sqlite3.connect(":memory:") as connection:
        connection.deserialize(builder.build("kumomta", data))
        check.assertEqual(
            connection.execute(
                "SELECT tenant_id, target FROM recipients WHERE address = 'a@example.test' ORDER BY target"
            ).fetchall(),
            [("t1", "first@example.test"), ("t1", "second@example.test")],
        )


def test_unicode_digits_in_manifest_timestamp_are_rejected(broker):
    params = broker.stage()
    rewrite_manifest(broker, params, lambda manifest: manifest.update(created_at="٢٠٢٦-12-23T00:00:00Z"))
    check.assertEqual(code(install(broker, params)), "validation_failed")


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


def test_replay_after_eviction_is_refused_without_effect(broker, supervisor, monkeypatch):
    monkeypatch.setattr("app.broker.journal.MAX_RECORDS_PER_UID", 1)
    params = broker.stage()
    check.assertEqual(install(broker, params, "install-1")["status"], "succeeded")
    enable = {"service": "clamav", "state": "enabled", "revision": 1}
    disable = {"service": "clamav", "state": "disabled", "revision": 2}
    check.assertEqual(broker.call("service.set_state", enable, "enable-1")["status"], "succeeded")
    check.assertEqual(broker.call("service.set_state", disable, "disable-1")["status"], "succeeded")
    check.assertEqual(code(install(broker, params, "install-1")), "generation_conflict")
    check.assertEqual(code(broker.call("service.set_state", enable, "enable-1")), "generation_conflict")
    check.assertEqual(set(supervisor.states.values()), {"STOPPED"})
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["result"]["generation"], 1)


def killed_broker(config: Config, step: str, request: Request) -> None:
    """Child process: a real broker that receives SIGKILL when it reaches `step`."""
    owner = generations.Generations if step == "observe" else generations
    setattr(owner, step, lambda *_args: os.kill(os.getpid(), signal.SIGKILL))
    dispatcher = Dispatcher(config)
    dispatcher.start()
    dispatcher.handle(config.manager_uid, request)


@pytest.mark.parametrize(
    ("step", "status"), [("write_new", "failed"), ("fsync_dir", "failed"), ("observe", "succeeded")]
)
def test_sigkill_during_install_is_resolved_by_observation(broker, step, status):
    params = broker.stage()
    request = Request("r1", Operation.GENERATION_INSTALL, 15000, params, "key-1")
    child = multiprocessing.get_context("spawn").Process(target=killed_broker, args=(broker.config, step, request))
    child.start()
    child.join(30)
    check.assertEqual(child.exitcode, -signal.SIGKILL)
    broker.restart()
    reply = install(broker, params, "key-1")
    check.assertEqual(reply["status"], status, reply)
    check.assertFalse(list((broker.config.projection_root / "dovecot" / "generations").glob(".tmp-*")))


def fail_saving_outcomes(monkeypatch):
    original = Journal.save

    def save(self, uid, record):
        if record.status is not None:
            raise OSError(errno.ENOSPC, "full")
        original(self, uid, record)

    monkeypatch.setattr(Journal, "save", save)


def test_unrecorded_outcome_is_answered_and_resolved_without_restart(broker, monkeypatch):
    params = broker.stage()
    fail_saving_outcomes(monkeypatch)
    reply = install(broker, params, "key-1")
    check.assertEqual((reply["status"], code(reply)), ("uncertain", "internal_error"))
    lookup = {"operation_id": reply["operation_id"]}
    check.assertEqual(broker.call("operation.get", lookup)["status"], "succeeded")
    broker.restart()
    monkeypatch.undo()
    check.assertEqual(install(broker, params, "key-1")["status"], "succeeded")


def test_full_volume_leaves_no_partial_generation(broker, monkeypatch):
    def full(*_args: object) -> None:
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr("app.broker.generations.write_new", full)
    check.assertEqual(install(broker, broker.stage())["status"], "uncertain")
    check.assertFalse(list((broker.config.projection_root / "dovecot" / "generations").iterdir()))


def test_interrupted_service_change_is_uncertain(broker):
    dispatcher = broker.server.dispatcher
    params = {"service": "clamav", "state": "enabled", "revision": 1}
    request = Request("r1", Operation.SERVICE_SET_STATE, 1000, params, "key-s")
    Journal(broker.config.state_dir).start(broker.config.manager_uid, request)
    check.assertEqual(dispatcher.handle(broker.config.manager_uid, request).status, "uncertain")


def test_stalled_builder_is_killed_at_the_deadline(broker, monkeypatch, tmp_path):
    stalled = tmp_path / "stalled.py"
    stalled.write_text("import time\ntime.sleep(60)\n")
    monkeypatch.setattr("app.broker.generations.BUILDER", stalled)
    params = broker.stage(data={"users.json": {"users": many_users(3000)}})
    started = time.monotonic()
    reply = broker.call("generation.install", params, deadline_ms=700)
    check.assertEqual((reply["status"], code(reply)), ("failed", "deadline_exceeded"))
    check.assertLess(time.monotonic() - started, 5)
    monkeypatch.undo()
    check.assertEqual(install(broker, broker.stage())["status"], "succeeded")


def many_users(count):
    user = DATA["dovecot"]["users.json"]["users"][0]
    return [user | {"mailbox_id": f"m{n}", "address": f"u{n}@example.test"} for n in range(count)]


def test_builder_stops_at_the_page_limit():
    with pytest.raises(sqlite3.OperationalError):
        builder.build("dovecot", {"users": many_users(200)}, max_pages=5)


def test_total_target_limit(broker, monkeypatch):
    monkeypatch.setattr("app.broker.projections.MAX_TOTAL_TARGETS", 0)
    check.assertEqual(code(install(broker, broker.stage("kumomta"))), "validation_failed")


def test_generation_step_is_bounded(broker):
    check.assertEqual(
        code(install(broker, broker.stage(generation=1001) | {"expected_generation": 0})), "validation_failed"
    )
    check.assertEqual(
        install(broker, broker.stage(generation=1000) | {"expected_generation": 0})["status"], "succeeded"
    )


def test_data_file_above_the_read_limit_is_rejected(broker, monkeypatch):
    # The manifest stays valid, so only the bounded read can refuse the file.
    params = broker.stage()
    monkeypatch.setattr("app.broker.projections.MAX_DATA_FILE", 100)
    check.assertEqual(code(install(broker, params)), "artifact_rejected")


def test_tampered_active_generation_is_not_reported_as_effective(broker):
    install(broker, broker.stage())
    (broker.config.projection_root / "dovecot" / "current" / "users.sqlite").write_bytes(b"x")
    reply = broker.call("generation.observe", {"engine": "dovecot"})
    check.assertEqual((reply["status"], code(reply)), ("failed", "outcome_unknown"))


def fake_builder(monkeypatch, tmp_path, source):
    script = tmp_path / "builder_double.py"
    script.write_text(source)
    monkeypatch.setattr("app.broker.generations.BUILDER", script)


ENDLESS = "import sys\nwhile True:\n    sys.stdout.buffer.write(bytes(65536))\n"
PARTIAL = "import sys\nsys.stdout.buffer.write(b'SQLite')\nsys.stdout.flush()\n"


@pytest.mark.parametrize(
    ("source", "failure"),
    [
        (ENDLESS, "internal_error"),
        (PARTIAL + "sys.exit(1)\n", "internal_error"),
        (PARTIAL + "import time\ntime.sleep(60)\n", "deadline_exceeded"),
    ],
    ids=["endless", "partial-then-exit", "partial-then-stall"],
)
def test_bad_builder_output_is_bounded_and_never_installed(broker, monkeypatch, tmp_path, source, failure):
    fake_builder(monkeypatch, tmp_path, source)
    reply = broker.call("generation.install", broker.stage(), deadline_ms=3000)
    check.assertEqual((reply["status"], code(reply)), ("failed", failure))
    check.assertEqual(broker.call("generation.observe", {"engine": "dovecot"})["result"]["generation"], 0)


def test_address_space_limit_takes_effect(broker, monkeypatch, tmp_path):
    fake_builder(
        monkeypatch,
        tmp_path,
        "import os, sys\n"
        f"sys.path.insert(0, {str(Path(builder.__file__).parent)!r})\n"
        "import builder\n"
        "pages = int(open('/proc/self/statm').read().split()[0])\n"
        "builder.MAX_ADDRESS_SPACE = pages * os.sysconf('SC_PAGE_SIZE') + 2 * 1024 * 1024\n"
        "builder.main()\n",
    )
    params = broker.stage(data={"users.json": {"users": many_users(20000)}})
    check.assertEqual(code(install(broker, params)), "validation_failed")


@pytest.mark.parametrize(("active", "status"), [(0, "failed"), (2, "uncertain")])
def test_late_recovery_does_not_deny_a_superseded_install(broker, active, status):
    params = broker.stage()
    request = Request("r1", Operation.GENERATION_INSTALL, 15000, params, "key-1")
    Journal(broker.config.state_dir).start(broker.config.manager_uid, request)
    if active:
        check.assertEqual(
            install(broker, broker.stage(generation=active) | {"expected_generation": 0})["status"], "succeeded"
        )
    check.assertEqual(install(broker, params, "key-1")["status"], status)


def test_failed_link_switch_removes_the_renamed_generation(broker, monkeypatch):
    install(broker, broker.stage())

    def fail(*_args: object) -> None:
        raise OSError(errno.ENOSPC, "full")

    monkeypatch.setattr(Path, "symlink_to", fail)
    params = broker.stage(generation=2)
    check.assertEqual(install(broker, params)["status"], "uncertain")
    generations = broker.config.projection_root / "dovecot" / "generations"
    check.assertEqual([path.name for path in generations.iterdir()], ["1"])


@pytest.mark.parametrize(("size", "accepted"), [(50 * 1024 * 1024, True), (50 * 1024 * 1024 + 1, False)])
def test_the_projected_message_size_is_bounded_at_50_mib(size, accepted):
    body = {
        "domains": [],
        "occupied": [],
        "senders": [],
        "catchalls": [],
        "recipients": [],
        "required_tls_domains": [],
        "max_message_bytes": size,
    }
    check.assertEqual(
        projections.validate_data("kumomta", "policy.json", json.dumps(body).encode()) is not None, accepted
    )


@pytest.mark.parametrize(
    "attack",
    [
        "missing_occupied",
        "foreign_target",
        "catchall_domain",
        "unknown_sender",
        "blocked_target",
        "duplicate_occupied",
        "missing_sender",
    ],
)
def test_inconsistent_namespace_is_refused_without_replacing_last_good(broker, attack):
    policy = json.loads(json.dumps(DATA["kumomta"]["policy.json"]))
    check.assertEqual(install(broker, broker.stage("kumomta"))["status"], "succeeded")
    if attack == "missing_occupied":
        policy["occupied"].pop()
    elif attack == "foreign_target":
        policy["occupied"][0]["tenant_id"] = "foreign"
    elif attack == "catchall_domain":
        policy["catchalls"] = [{"domain": "other.test", "tenant_id": "t1", "target": "user@example.test"}]
    elif attack == "unknown_sender":
        policy["senders"].append({"address": "unknown@example.test", "tenant_id": "t1", "mailbox": "user@example.test"})
    elif attack == "blocked_target":
        policy["occupied"][0]["receive_state"] = "receive_blocked"
    elif attack == "duplicate_occupied":
        policy["occupied"].append(policy["occupied"][0])
    else:
        policy["senders"].pop(0)
    reply = install(broker, broker.stage("kumomta", generation=2, data={"policy.json": policy}))
    check.assertEqual(code(reply), "validation_failed")
    check.assertEqual(broker.call("generation.observe", {"engine": "kumomta"})["result"]["generation"], 1)
