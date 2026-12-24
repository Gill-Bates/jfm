#!/usr/bin/env python3
#
# tests/poc/image/test_health.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Execute the image's process-health check with isolated supervisor status replies."""

import json
import os
import pwd
import select
import shlex
import socket
import subprocess
import sys
import threading
import unittest
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
HEALTH = ROOT / "docker/rootfs/usr/local/sbin/jfm-health"
PROGRAMS = ("broker", "manager", "jfm-cert", "valkey", "unbound", "rspamd", "dovecot", "kumod")
check = unittest.TestCase()


def probe(tmp_path, status, *, exit_code=0, resolver_exit=0, process_root=None, **inspection):
    reply = tmp_path / "status"
    reply.write_text(status)
    executable = tmp_path / "supervisorctl"
    executable.write_text('#!/bin/sh\ncat "$STATUS_FILE"\nexit "$STATUS_EXIT"\n')
    executable.chmod(0o700)
    # The real DNS query is covered by tests/resolver_core against a running daemon.
    interpreter = tmp_path / "python3"
    interpreter.write_text(f"#!/bin/sh\nexit {resolver_exit}\n")
    interpreter.chmod(0o700)
    environment = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "STATUS_FILE": str(reply),
        "STATUS_EXIT": str(exit_code),
    }
    source = HEALTH.read_text()
    identity = inspection.get("identity")
    if identity is None:
        # Synthetic proc fixtures cannot prove a real cross-UID inspection. Record the production argv.
        inspector = tmp_path / "setpriv"
        inspector.write_text(
            '#!/bin/sh\nprintf "%s\\n" "$@" > "$INSPECTOR_ARGS"\n'
            "for argument in --reuid=rspamd --regid=rspamd --clear-groups --inh-caps=-all "
            "--ambient-caps=-all --no-new-privs --; do\n"
            '    [ "$1" = "$argument" ] || exit 1\n    shift\ndone\n'
            '[ "$INSPECTOR_EXIT" = 0 ] || exit "$INSPECTOR_EXIT"\nexec "$@"\n'
        )
        inspector.chmod(0o700)
        environment["INSPECTOR_ARGS"] = str(tmp_path / "inspector-args")
        environment["INSPECTOR_EXIT"] = str(inspection.get("inspector_exit", 0))
        source = source.replace("/usr/bin/setpriv", str(inspector))
    else:
        source = source.replace("--reuid=rspamd", f"--reuid={identity[0]}")
        source = source.replace("--regid=rspamd", f"--regid={identity[1]}")
    readlink = tmp_path / "readlink"
    if readlink.exists():
        source = source.replace("/usr/bin/readlink", str(readlink))
    if process_root is not None:
        source = source.replace("/proc/", f"{process_root}/")
    return subprocess.run(
        ["/usr/bin/bash", "-s"],
        input=source.encode(),
        env=environment,
        capture_output=True,
        check=False,
        timeout=5,
    ).returncode


def running(programs=PROGRAMS):
    return "".join(f"{program} RUNNING pid 123, uptime 0:01:00\n" for program in programs)


@pytest.fixture
def process_root(tmp_path):
    directory = tmp_path / "processes" / "123"
    directory.mkdir(parents=True)
    (directory / "exe").symlink_to("/usr/bin/rspamd")
    return directory.parent


def test_all_mandatory_processes_are_required(tmp_path, process_root):
    check.assertEqual(probe(tmp_path, running(), process_root=process_root), 0)
    check.assertEqual(
        (tmp_path / "inspector-args").read_text().splitlines(),
        [
            "--reuid=rspamd",
            "--regid=rspamd",
            "--clear-groups",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
            "--",
            "/usr/bin/readlink",
            "--",
            str(process_root / "123" / "exe"),
        ],
    )


@pytest.mark.parametrize("missing", PROGRAMS)
def test_a_missing_process_is_not_healthy(tmp_path, process_root, missing):
    check.assertNotEqual(probe(tmp_path, running(p for p in PROGRAMS if p != missing), process_root=process_root), 0)


@pytest.mark.parametrize("state", ["STOPPED", "STARTING", "BACKOFF", "EXITED", "FATAL"])
def test_failed_or_starting_process_is_not_healthy(tmp_path, process_root, state):
    status = running().replace("manager RUNNING", f"manager {state}")
    check.assertEqual(probe(tmp_path, status, exit_code=3, process_root=process_root), 1)


def test_failed_certificate_worker_is_not_healthy(tmp_path, process_root):
    status = running().replace("jfm-cert RUNNING", "jfm-cert FATAL")
    check.assertEqual(probe(tmp_path, status, exit_code=3, process_root=process_root), 1)


@pytest.mark.parametrize("status", ["", "manager RUNNING pid 123\n", "not a supervisor response\n"])
def test_empty_or_incomplete_status_is_not_healthy(tmp_path, process_root, status):
    check.assertNotEqual(probe(tmp_path, status, process_root=process_root), 0)


def test_supervisor_error_is_not_healthy(tmp_path, process_root):
    check.assertNotEqual(probe(tmp_path, running(), exit_code=1, process_root=process_root), 0)


def test_optional_programs_do_not_mask_mandatory_process_liveness(tmp_path, process_root):
    status = running() + "clamd STOPPED disabled\nfreshclam STOPPED disabled\n"
    check.assertEqual(probe(tmp_path, status, exit_code=3, process_root=process_root), 0)


def test_running_processes_without_a_resolver_answer_are_not_healthy(tmp_path, process_root):
    check.assertNotEqual(probe(tmp_path, running(), resolver_exit=1, process_root=process_root), 0)


def test_running_cleanup_wrapper_is_not_healthy(tmp_path):
    with subprocess.Popen(["/usr/bin/bash", "-c", "read -r line"], stdin=subprocess.PIPE) as child:
        status = running().replace("rspamd RUNNING pid 123,", f"rspamd RUNNING pid {child.pid},")
        check.assertEqual(Path(f"/proc/{child.pid}/exe").readlink(), Path("/usr/bin/bash"))
        check.assertNotEqual(probe(tmp_path, status), 0)
    check.assertNotEqual(probe(tmp_path, status), 0)


@pytest.mark.parametrize("pid", ["", "0", "-1", "123x", "../123"])
def test_malformed_rspamd_pid_is_not_healthy(tmp_path, process_root, pid):
    status = running().replace("rspamd RUNNING pid 123,", f"rspamd RUNNING pid {pid},")
    check.assertNotEqual(probe(tmp_path, status, process_root=process_root), 0)
    check.assertFalse((tmp_path / "inspector-args").exists())


def test_ambiguous_rspamd_status_is_not_healthy(tmp_path, process_root):
    status = running() + "rspamd RUNNING pid 123, uptime 0:01:00\n"
    check.assertNotEqual(probe(tmp_path, status, process_root=process_root), 0)
    check.assertFalse((tmp_path / "inspector-args").exists())


@pytest.mark.parametrize("unknown", [0, 1], ids=["uid", "gid"])
def test_rspamd_identity_lookup_failure_is_not_healthy(tmp_path, process_root, unknown):
    identity = [str(os.getuid()), str(os.getgid())]
    identity[unknown] = "jfm-health-no-such-account"
    check.assertEqual(probe(tmp_path, running(), process_root=process_root, identity=identity), 1)


def test_privilege_change_failure_is_not_healthy(tmp_path, process_root):
    check.assertEqual(probe(tmp_path, running(), process_root=process_root, inspector_exit=127), 1)


@pytest.mark.parametrize("dumpable", [1, 0], ids=["inspectable", "not-dumpable"])
def test_real_inspector_has_no_capabilities_and_respects_proc_access(dumpable):
    command = HEALTH.read_text().split('rspamd_executable="$(')[1].split(')" || exit 1')[0]
    arguments = shlex.split(command.replace("\\\n", ""))
    # Root can exercise a real cross-UID boundary using an existing account, never a host account change.
    account = pwd.getpwnam("nobody") if os.geteuid() == 0 else pwd.getpwuid(os.getuid())
    arguments[1] = f"--reuid={account.pw_name}"
    arguments[2] = f"--regid={account.pw_gid}"
    if os.geteuid() != 0:
        arguments[3] = "--keep-groups"  # An unprivileged test runner cannot call setgroups.
    inspector = arguments.copy()
    arguments[8:] = [
        "/usr/bin/python3",
        "-I",
        "-c",
        (
            "import ctypes, json, sys; from pathlib import Path; "
            "libc = ctypes.CDLL(None); libc.prctl(4, int(sys.argv[1]), 0, 0, 0); "
            'print(json.dumps(dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() '
            'if ":" in line) | {"dumpable": libc.prctl(3, 0, 0, 0, 0)}), flush=True); sys.stdin.readline()'
        ),
        str(dumpable),
    ]
    with subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-c",
            'import json, os; os.execv("/usr/bin/setpriv", json.loads(os.environ["JFM_TEST_ARGS"]))',
        ],
        env={**os.environ, "JFM_TEST_ARGS": json.dumps(arguments)},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as child:
        try:
            check.assertTrue(select.select([child.stdout], [], [], 5)[0], "inspector child did not start")
            status = json.loads(child.stdout.readline())
            check.assertEqual([int(uid) for uid in status["Uid"].split()], [account.pw_uid] * 4)
            check.assertEqual([int(gid) for gid in status["Gid"].split()], [account.pw_gid] * 4)
            if os.geteuid() == 0:
                check.assertEqual(status["Groups"].strip(), "")
            for capability in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
                check.assertEqual(int(status[capability], 16), 0)
            check.assertEqual(int(status["NoNewPrivs"]), 1)
            check.assertEqual(status["dumpable"], dumpable)
            inspector[-1] = f"/proc/{child.pid}/exe"
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    'import json, os; os.execv("/usr/bin/setpriv", json.loads(os.environ["JFM_TEST_ARGS"]))',
                ],
                env={**os.environ, "JFM_TEST_ARGS": json.dumps(inspector)},
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
            check.assertEqual(result.returncode == 0, bool(dumpable), result.stderr)
            if dumpable:
                check.assertEqual(result.stdout.strip(), str(Path("/usr/bin/python3").resolve()))
            if os.geteuid() == 0:
                direct_arguments = [
                    "/usr/bin/setpriv",
                    "--bounding-set=-sys_ptrace",
                    "--inh-caps=-all",
                    "--ambient-caps=-all",
                    "--",
                    "/usr/bin/readlink",
                    "--",
                    f"/proc/{child.pid}/exe",
                ]
                direct = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        'import json, os; os.execv("/usr/bin/setpriv", json.loads(os.environ["JFM_TEST_ARGS"]))',
                    ],
                    env={**os.environ, "JFM_TEST_ARGS": json.dumps(direct_arguments)},
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
                check.assertNotEqual(direct.returncode, 0, "root unexpectedly bypassed the cross-UID boundary")
        finally:
            child.communicate(input="\n", timeout=5)


@pytest.mark.parametrize("evidence", ["missing", "not-link", "/usr/bin/bash", "/usr/bin/rspamd (deleted)"])
def test_missing_or_wrong_rspamd_executable_is_not_healthy(tmp_path, process_root, evidence):
    executable = process_root / "123" / "exe"
    executable.unlink()
    if evidence == "not-link":
        executable.write_text("/usr/bin/rspamd")
    elif evidence != "missing":
        executable.symlink_to(evidence)
    check.assertNotEqual(probe(tmp_path, running(), process_root=process_root), 0)


def test_unreadable_rspamd_executable_is_not_healthy(tmp_path, process_root):
    readlink = tmp_path / "readlink"
    readlink.write_text("#!/bin/sh\nprintf '/usr/bin/rspamd\\n'\nexit 1\n")
    readlink.chmod(0o700)
    check.assertNotEqual(probe(tmp_path, running(), process_root=process_root), 0)


@pytest.mark.parametrize(
    ("reply", "healthy"),
    [(b"HTTP/1.1 200 OK\r\n\r\n", True), (b"HTTP/1.1 503 No\r\n\r\n", False), (None, False), ("refused", False)],
)
def test_web_probe_needs_an_answer_from_the_manager(reply, healthy):
    source = HEALTH.read_text().split("<<'WEB'\n")[1].split("\nWEB\n")[0]
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        if reply != "refused":
            server.listen()
        source = source.replace("8080", str(server.getsockname()[1]))

        def answer():
            connection, _ = server.accept()
            with connection:
                connection.recv(1024)
                connection.sendall(reply)

        if isinstance(reply, bytes):
            threading.Thread(target=answer, daemon=True).start()
        result = subprocess.run(
            [sys.executable, "-I", "-"], input=source.encode(), capture_output=True, check=False, timeout=8
        )
    check.assertEqual(result.returncode == 0, healthy, result.stderr)
