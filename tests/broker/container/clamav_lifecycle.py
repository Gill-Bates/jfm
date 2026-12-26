#!/usr/bin/env python3
#
# tests/broker/container/clamav_lifecycle.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Owned foreground fixture: native ClamAV adoption, offline updater and persisted broker intent."""

import configparser
import hashlib
import json
import logging
import os
import socket
import stat
import subprocess
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from check_image import MANAGER, call, set_clamav

check = unittest.TestCase()
log = logging.getLogger("clamav_lifecycle")
EVIDENCE = Path("/run/jfm-fixture-evidence")
SEED = Path("/mnt/jfm-signature-seed")
# Publish daily last: the product launcher must not start while the seed set is being copied.
DATABASES = ("main.cvd", "bytecode.cvd", "daily.cvd")
SCANNER_SOCKET = Path("/run/jfm/clamd/clamd.sock")
RULE = Path("/var/lib/jfm/scanner-rule/antivirus.conf")
SCANNER_UID = 10040
MAX_DATABASE_BYTES = 512 * 1024 * 1024
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def record(event: str, **values: object) -> None:
    with (EVIDENCE / "observations.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"event": event, **values}) + "\n")


def observe() -> dict:
    return call(MANAGER, "service.observe", {"service": "clamav"})["result"]


def wait_for(predicate, description: str) -> None:
    deadline = time.monotonic() + 45
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return
        time.sleep(0.2)  # Real broker and native clamd readiness polling, not elapsed-time success.
    record("wait_failed", description=description, last=last, processes=processes())
    raise AssertionError(description)


def processes() -> dict[str, list[dict]]:
    found = {"clamd": [], "freshclam": [], "agent": []}
    for directory in Path("/proc").iterdir():
        if not directory.name.isdigit():
            continue
        try:
            command = (directory / "comm").read_text().strip()
            arguments = (directory / "cmdline").read_bytes().split(b"\0")
            status = dict(line.split(":", 1) for line in (directory / "status").read_text().splitlines())
        except FileNotFoundError, ProcessLookupError:
            continue
        name = None
        if (
            command in {"clamd", "freshclam"}
            and arguments[0]
            == {
                "clamd": b"/usr/local/sbin/clamd",
                "freshclam": b"/usr/local/bin/freshclam",
            }[command]
        ):
            name = command
        elif b"/opt/jfm/app/broker/freshclam_agent.py" in arguments:
            name = "agent"
        if name is not None:
            found[name].append({"pid": int(directory.name), "ppid": int(status["PPid"]), "uids": status["Uid"].split()})
    return found


def seed_databases() -> None:
    for name in DATABASES:
        descriptor = os.open(SEED / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as source:
            metadata = os.fstat(source.fileno())
            check.assertTrue(stat.S_ISREG(metadata.st_mode), name)
            check.assertGreater(metadata.st_size, 512, name)
            check.assertLessEqual(metadata.st_size, MAX_DATABASE_BYTES, name)
            check.assertTrue(source.read(512).startswith(b"ClamAV-VDB:"), name)
            source.seek(0)
            digest = hashlib.sha256()
            target = Path("/var/lib/jfm/clamav") / name
            temporary = target.with_name(f".{name}.seed")
            with temporary.open("xb") as destination:
                os.fchmod(destination.fileno(), 0o600)
                os.fchown(destination.fileno(), SCANNER_UID, SCANNER_UID)
                while data := source.read(1024 * 1024):
                    digest.update(data)
                    destination.write(data)
                destination.flush()
                os.fsync(destination.fileno())
            check.assertEqual(temporary.stat().st_size, metadata.st_size, name)
            temporary.replace(target)
            record("seed_copy", name=name, bytes=metadata.st_size, sha256=digest.hexdigest())


def scan(payload: str) -> dict:
    body = (
        "From: probe@localhost\r\nTo: probe@localhost\r\nSubject: scanner probe\r\nMIME-Version: 1.0\r\n"
        f"Content-Type: text/plain\r\n\r\n{payload}\r\n"
    ).encode()
    header = f"POST /checkv2 HTTP/1.0\r\nContent-Length: {len(body)}\r\n\r\n".encode()
    with socket.socket(socket.AF_UNIX) as connection:
        connection.settimeout(12)
        connection.connect("/run/jfm/scan/rspamd.sock")
        connection.sendall(header + body)
        response = bytearray()
        while data := connection.recv(65536):
            response += data
    head, _, content = bytes(response).partition(b"\r\n\r\n")
    check.assertEqual(head.split()[1], b"200", head)
    result = json.loads(content)
    check.assertIsInstance(result["symbols"], dict)
    return result


def assert_native(state: str, revision: int | None) -> None:
    observed, native = observe(), processes()
    record("native_state", observed=observed, processes=native)
    check.assertEqual(
        observed,
        {
            "service": "clamav",
            "desired": state,
            "state": "running" if state == "enabled" else "disabled",
            "revision": revision,
        },
    )
    if state == "enabled":
        for name in native:
            check.assertEqual(len(native[name]), 1, native)
            check.assertEqual(native[name][0]["uids"], [str(SCANNER_UID)] * 4, native)
        check.assertEqual(native["freshclam"][0]["ppid"], native["agent"][0]["pid"], native)
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(1)
            connection.connect(str(SCANNER_SOCKET))
            connection.sendall(b"zPING\0")
            check.assertEqual(connection.recv(16).rstrip(b"\0\n"), b"PONG")
        check.assertTrue(RULE.is_file())
        result = scan(EICAR)
        symbols = {name for name in result["symbols"] if name.startswith("CLAM_")}
        check.assertEqual(symbols, {"CLAM_VIRUS", "CLAM_VIRUS_PART"}, result)
        check.assertEqual(result["action"], "reject", result)
    else:
        check.assertTrue(all(not entries for entries in native.values()), native)
        check.assertFalse(SCANNER_SOCKET.exists())
        check.assertNotIn(str(SCANNER_SOCKET), Path("/proc/net/unix").read_text())
        check.assertFalse(RULE.exists())
        for _ in range(3):
            check.assertFalse(any(name.startswith("CLAM_") for name in scan(EICAR)["symbols"]))
    clean = scan("Harmless synthetic content.")
    check.assertFalse(any(name.startswith("CLAM_") for name in clean["symbols"]), clean)
    record("scan_verified", state=state, revision=revision, clean_action=clean["action"])


def await_running() -> bool:
    native = processes()
    return observe()["state"] == "running" and all(native.values())


def enable() -> str:
    wait_for(lambda: Path("/run/jfm/broker/broker.sock").is_socket(), "Broker not ready")
    wait_for(lambda: Path("/run/jfm/scan/rspamd.sock").is_socket(), "Rspamd scan socket not ready")
    config = configparser.ConfigParser()
    config.read("/run/jfm/supervisor.d/clamav.conf")
    check.assertFalse(config.getboolean("program:clamd", "autostart"))
    check.assertFalse(config.getboolean("program:freshclam", "autostart"))
    check.assertEqual(observe()["state"], "disabled")
    check.assertNotIn("TCPSocket", Path("/etc/jfm/clamav/clamd.conf").read_text())
    assert_native("disabled", None)
    reply = set_clamav("enabled", 1)
    check.assertEqual(reply["status"], "accepted", reply)
    check.assertEqual(reply["result"]["state"], "pending_enable")
    check.assertFalse(processes()["clamd"], "Missing databases must not bypass the product launcher")
    seed_databases()
    wait_for(await_running, "Native clamd, freshclam child and Rspamd adoption not all ready")
    result = call(MANAGER, "operation.get", {"operation_id": reply["operation_id"]})
    check.assertEqual(result["status"], "succeeded", result)
    assert_native("enabled", 1)
    record("offline_updater", observation=call(MANAGER, "antivirus.observe", {}), successful_download_proven=False)
    record("enabled", operation_id=reply["operation_id"], result=result)
    return reply["operation_id"]


def restore(operation_id: str) -> None:
    before = Path("/var/lib/jfm/broker/services.json").read_bytes()
    subprocess.run(
        ["/usr/local/bin/supervisorctl", "-c", "/etc/jfm/supervisord.conf", "restart", "broker"],
        check=True,
        timeout=90,
    )
    wait_for(
        lambda: call(MANAGER, "service.observe", {"service": "clamav"}).get("status") == "succeeded",
        "Broker did not become responsive after restart",
    )
    wait_for(await_running, "Persisted ClamAV intent not restored with native processes")
    check.assertEqual(observe()["revision"], 1)
    check.assertEqual(Path("/var/lib/jfm/broker/services.json").read_bytes(), before)
    check.assertEqual(call(MANAGER, "operation.get", {"operation_id": operation_id})["status"], "succeeded")
    assert_native("enabled", 1)
    record("broker_restart_verified", operation_id=operation_id)


def switch(state: str, revision: int) -> None:
    reply = set_clamav(state, revision)
    record("switch_reply", reply=reply)
    check.assertIn(reply["status"], ("accepted", "succeeded"), reply)
    wanted = "running" if state == "enabled" else "disabled"
    wait_for(lambda: observe()["state"] == wanted, "ClamAV switch not adopted")
    if state == "enabled":
        wait_for(await_running, "Native freshclam child missing after re-enable")
    check.assertEqual(call(MANAGER, "operation.get", {"operation_id": reply["operation_id"]})["status"], "succeeded")
    assert_native(state, revision)


def lifecycle() -> None:
    operation_id = enable()
    restore(operation_id)
    switch("disabled", 2)
    switch("enabled", 3)
    switch("disabled", 4)
    record("offline_update_gap", observation=call(MANAGER, "antivirus.observe", {}), successful_download_proven=False)
    log.info("PASS native off/on/broker-restart/off/re-enable/final-off; no SMTP delivery or update-download proof")


def main() -> None:
    record(
        "source_snapshot",
        files={
            str(path.relative_to("/opt/jfm/app")): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(Path("/opt/jfm/app").rglob("*.py"))
        },
    )
    with (EVIDENCE / "supervisor.log").open("wb") as output:
        supervisor = subprocess.Popen(["/usr/local/sbin/jfm-start"], stdout=output, stderr=subprocess.STDOUT)
        record("owned_bootstrap", pid=supervisor.pid)
        try:
            lifecycle()
        finally:
            if supervisor.poll() is None:
                supervisor.terminate()
            try:
                supervisor.wait(timeout=90)
            except subprocess.TimeoutExpired:
                record("cleanup_pending", supervisor_pid=supervisor.pid)
                raise
            record("supervisor_reaped", returncode=supervisor.returncode)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    main()
