#!/usr/bin/env python3
#
# tests/broker/container/check_image.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Container test: broker boundary with real UIDs against the product image; run by run.sh as root."""

import hashlib
import json
import os
import pwd
import socket
import struct
import subprocess
import sys
import time
import unittest
import uuid
from pathlib import Path

sys.path.insert(0, "/opt/jfm/runtime/broker")

from jfm_broker import builder

SOCKET = "/run/jfm/broker/broker.sock"
STAGING = Path("/var/lib/jfm/staging/manager")
PROJECTIONS = Path("/var/lib/jfm/projections")
MANAGER, CERT, KUMOD, VMAIL, BROKER_GID = 10001, 10002, 10010, 10020, 11001
SERVICE_UIDS = (10003, 10004, 10005, 10006, 10007, KUMOD, VMAIL, 10021, 10022, 10030, 10031, 10040)
ENGINE_VERSIONS = json.loads(Path("/usr/share/jfm/engine-artifacts.json").read_text())["engines"]
USERS = {
    "users": [
        {
            "tenant_id": "t1",
            "mailbox_id": "m1",
            "address": "user@example.test",
            "password_hash": "{ARGON2ID}$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHQ$aGFzaGhhc2g",
            "quota_bytes": 1024,
        }
    ]
}


def as_user(uid: int, action, groups: tuple[int, ...] | None = None):
    """Run `action` in a forked child with the real UID, and its image groups unless given."""
    reader, writer = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(reader)
        try:
            gids = os.getgrouplist(pwd.getpwuid(uid).pw_name, uid) if groups is None else list(groups)
            os.setgroups(gids)
            os.setgid(uid)
            os.setuid(uid)
            payload = {"value": action()}
        except OSError as error:
            payload = {"error": type(error).__name__}
        os.write(writer, json.dumps(payload).encode())
        os._exit(0)
    os.close(writer)
    with os.fdopen(reader, "rb") as stream:
        data = stream.read()
    os.waitpid(child, 0)
    return json.loads(data)


def send(operation: str, params: dict) -> dict:
    body = {"protocol": 1, "request_id": "r1", "operation": operation, "deadline_ms": 30000, "params": params}
    body["idempotency_key"] = uuid.uuid4().hex
    payload = json.dumps(body).encode()
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(40)
        client.connect(SOCKET)
        client.sendall(struct.pack("!I", len(payload)) + payload)
        data = b""
        while chunk := client.recv(65536):
            data += chunk
    return json.loads(data[4:])


def call(uid: int, operation: str, params: dict, groups: tuple[int, ...] | None = None) -> dict:
    result = as_user(uid, lambda: send(operation, params), groups)
    return result.get("value", result)


def sha(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def stage(generation: int, users: dict = USERS) -> dict:
    """Write an artifact as the manager and return the install parameters."""
    name = uuid.uuid4().hex
    data = json.dumps(users).encode()
    manifest = json.dumps(
        {
            "schema_version": 1,
            "engine": "dovecot",
            "engine_version": ENGINE_VERSIONS["dovecot"]["version"],
            "generation": generation,
            "desired_revision": generation,
            "created_at": "2026-12-23T00:00:00Z",
            "files": [{"path": "users.json", "size": len(data), "digest": sha(data)}],
        }
    ).encode()

    def write() -> None:
        os.umask(0o077)
        (STAGING / name).mkdir()
        (STAGING / name / "users.json").write_bytes(data)
        (STAGING / name / "manifest.json").write_bytes(manifest)

    assert_ok(as_user(MANAGER, write))
    return {
        "engine": "dovecot",
        "artifact": {"artifact_id": name, "digest": sha(manifest)},
        "generation": generation,
        "expected_generation": generation - 1,
    }


def assert_ok(result: dict) -> None:
    unittest.TestCase().assertNotIn("error", result)


# Stand-ins that ignore SIGTERM, so the real supervisor stays in STOPPING for stopwaitsecs.
SUPERVISOR = """[supervisord]
nodaemon=true
user=root
logfile=/dev/null
logfile_maxbytes=0
pidfile=/run/jfm/supervisord.pid
[unix_http_server]
file=/run/jfm/supervisor.sock
chmod=0700
[rpcinterface:supervisor]
supervisor.rpcinterface_factory=supervisor.rpcinterface:make_main_rpcinterface
""" + "".join(
    f"""[program:{name}]
command=/usr/local/bin/python3 -I /run/jfm/test-stand-in.py {name}
autostart=false
startsecs=0
stopwaitsecs=3
stopasgroup=true
killasgroup=true
"""
    for name in ("freshclam", "clamd")
)


# The clamd stand-in answers the broker's readiness PING.
STAND_IN = """import signal, socket, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
if sys.argv[1] == "clamd":
    import os
    path = "/run/jfm/clamd/clamd.sock"
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    server.listen()
    while True:
        connection, _ = server.accept()
        with connection:
            connection.recv(16)
            connection.sendall(b"PONG\\0")
while True:
    time.sleep(1)
"""


def set_clamav(state: str, revision: int) -> dict:
    return call(MANAGER, "service.set_state", {"service": "clamav", "state": state, "revision": revision})


class Boundary(unittest.TestCase):
    broker: subprocess.Popen
    supervisor: subprocess.Popen

    @classmethod
    def setUpClass(cls) -> None:
        subprocess.run(
            ["/usr/bin/bash", "-c", "source <(head -n -1 /usr/local/sbin/jfm-start); create_directories"],
            check=True,
            timeout=30,
        )
        Path("/run/jfm/test-supervisord.conf").write_text(SUPERVISOR)
        Path("/run/jfm/test-stand-in.py").write_text(STAND_IN)
        cls.supervisor = subprocess.Popen(["/usr/local/bin/supervisord", "-c", "/run/jfm/test-supervisord.conf"])
        cls.broker = subprocess.Popen(["/usr/local/bin/python3", "-I", "-u", "-B", "/opt/jfm/runtime/broker/main.py"])
        for _ in range(200):
            if Path(SOCKET).is_socket():
                return
            time.sleep(0.05)
        cls.broker.kill()
        raise AssertionError

    @classmethod
    def tearDownClass(cls) -> None:
        cls.broker.terminate()
        cls.broker.wait(20)
        cls.supervisor.terminate()
        cls.supervisor.wait(20)

    def test_br1_only_broker_group_members_reach_the_socket(self):
        for uid in SERVICE_UIDS:
            with self.subTest(uid=uid):
                self.assertEqual(call(uid, "service.observe", {"service": "clamav"}), {"error": "PermissionError"})

    def test_br2_group_membership_alone_authorizes_nothing(self):
        for uid in SERVICE_UIDS:
            with self.subTest(uid=uid):
                reply = call(uid, "generation.observe", {"engine": "dovecot"}, groups=(BROKER_GID,))
                self.assertEqual(reply["error"]["code"], "forbidden_caller")
        report = {"revision": 1, "state": "pending"}
        self.assertEqual(call(MANAGER, "certificate.report", report)["error"]["code"], "forbidden_caller")
        self.assertEqual(call(CERT, "generation.observe", {"engine": "dovecot"})["error"]["code"], "forbidden_caller")
        self.assertEqual(call(CERT, "certificate.report", report)["error"]["code"], "operation_unavailable")

    def test_br3_to_br6_install_with_real_owners(self):
        def current() -> int:
            return call(MANAGER, "generation.observe", {"engine": "dovecot"})["result"]["generation"]

        def attack(prepare, actor: int = MANAGER) -> str:
            params = stage(current() + 1)
            directory = STAGING / params["artifact"]["artifact_id"]
            if actor == 0:
                prepare(directory)
            else:
                assert_ok(as_user(actor, lambda: prepare(directory)))
            return call(MANAGER, "generation.install", params)["error"]["code"]

        def replaced(make):
            def prepare(directory: Path) -> None:
                (directory / "users.json").unlink()
                make(directory / "users.json")

            return prepare

        cases = {
            "symlink to a root file": replaced(lambda p: p.symlink_to("/etc/shadow")),
            "fifo": replaced(os.mkfifo),
            "hard link": lambda d: os.link(d / "users.json", d.parent / uuid.uuid4().hex),
            "group writable": lambda d: (d / "users.json").chmod(0o620),
        }
        for name, prepare in cases.items():
            with self.subTest(name):
                self.assertEqual(attack(prepare), "artifact_rejected")
        with self.subTest("file of another UID"):
            self.assertEqual(attack(lambda d: os.chown(d / "users.json", CERT, CERT), actor=0), "artifact_rejected")
        with self.subTest("directory of another UID"):
            self.assertEqual(attack(lambda d: os.chown(d, CERT, CERT), actor=0), "artifact_rejected")

        generation = current() + 1
        params = stage(generation)
        installed = call(MANAGER, "generation.install", params)
        self.assertEqual(installed["status"], "succeeded", installed)
        lookup = {"operation_id": installed["operation_id"]}
        self.assertEqual(call(CERT, "operation.get", lookup)["error"]["code"], "not_found")
        self.assertEqual(call(0, "operation.get", lookup)["status"], "succeeded")
        self.assertEqual(call(MANAGER, "generation.install", params)["error"]["code"], "generation_conflict")

        database = PROJECTIONS / "dovecot" / "current" / "users.sqlite"
        self.assertIn("value", as_user(VMAIL, lambda: len(database.read_bytes())))
        for uid in (MANAGER, KUMOD):
            with self.subTest(reader=uid):
                self.assertEqual(as_user(uid, lambda: len(database.read_bytes())), {"error": "PermissionError"})
        self.assertEqual(as_user(VMAIL, lambda: database.write_bytes(b"x")), {"error": "PermissionError"})

    def test_manifest_for_another_engine_version_is_refused(self):
        generation = call(MANAGER, "generation.observe", {"engine": "dovecot"})["result"]["generation"] + 1
        installed = ENGINE_VERSIONS["dovecot"]["version"]
        ENGINE_VERSIONS["dovecot"]["version"] = installed + ".other"
        self.addCleanup(ENGINE_VERSIONS["dovecot"].update, version=installed)
        reply = call(MANAGER, "generation.install", stage(generation))
        self.assertEqual(reply["error"]["code"], "validation_failed")

    def test_enable_right_after_disable_leaves_the_service_on(self):
        self.assertEqual(set_clamav("enabled", 1)["result"]["state"], "running")
        # The disable request gives up while the programs are still stopping.
        body = {"service": "clamav", "state": "disabled", "revision": 2}
        stop = os.fork()
        if stop == 0:
            set_clamav(body["state"], body["revision"])
            os._exit(0)
        time.sleep(0.5)
        enabled = set_clamav("enabled", 3)
        os.waitpid(stop, 0)
        self.assertEqual(enabled["status"], "succeeded", enabled)
        observed = call(MANAGER, "service.observe", {"service": "clamav"})["result"]
        self.assertEqual((observed["desired"], observed["state"]), ("enabled", "running"))

    def test_running_builder_has_no_identity_descriptor_or_memory_of_the_broker(self):
        generation = call(MANAGER, "generation.observe", {"engine": "dovecot"})["result"]["generation"] + 1
        user = USERS["users"][0]
        many = [user | {"mailbox_id": f"m{n}", "address": f"u{n}@example.test"} for n in range(30000)]
        params = stage(generation, {"users": many})
        installer = os.fork()
        if installer == 0:
            os._exit(0 if call(MANAGER, "generation.install", params).get("status") == "succeeded" else 1)
        seen = None
        while (done := os.waitpid(installer, os.WNOHANG)) == (0, 0):
            seen = seen or inspect_builder()
        self.assertEqual(done[1], 0)
        self.assertIsNotNone(seen, "builder process was never observed")
        status, descriptors, limits = seen
        self.assertEqual(status["Uid"], ["10006"] * 4)
        self.assertEqual(status["Gid"], ["10006"] * 4)
        self.assertEqual(status["Groups"], [])
        self.assertLessEqual(descriptors, {"0", "1", "2"})
        self.assertIn(str(builder.MAX_ADDRESS_SPACE), limits)


def inspect_builder() -> tuple[dict, set, str] | None:
    """Status, descriptors and limits of the builder once it has set its limits."""
    for process in Path("/proc").iterdir():
        try:
            if not process.name.isdigit() or b"builder.py" not in (process / "cmdline").read_bytes():
                continue
            limits = (process / "limits").read_text()
            if str(builder.MAX_ADDRESS_SPACE) not in limits:
                continue
            lines = (process / "status").read_text().splitlines()
            status = {name: value.split() for name, value in (line.split(":", 1) for line in lines)}
            return status, {entry.name for entry in (process / "fd").iterdir()}, limits
        except OSError:
            continue
    return None


if __name__ == "__main__":
    unittest.main(verbosity=2)
