#!/usr/bin/env python3
#
# tests/broker/test_listener.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""The web port holder and the manager's side of its handoff, over real local sockets."""

import contextlib
import os
import socket
import threading
import unittest

import pytest

from app.broker import listener as holder
from app.manager import service

check = unittest.TestCase()


@contextlib.contextmanager
def bound():
    listener, guard = holder.bind(0)
    with guard, listener:
        yield listener


@pytest.fixture
def handoff(tmp_path):
    with socket.socket(socket.AF_UNIX) as server:
        server.bind(str(tmp_path / "handoff.sock"))
        server.listen()
        yield server, str(tmp_path / "handoff.sock")


def serve_once(server, listener, uid):
    def answer():
        # A refused handoff raises; the holder's main loop logs it.
        with contextlib.suppress(OSError):
            holder.serve(server, listener, uid)

    thread = threading.Thread(target=answer)
    thread.start()
    return thread


def test_holder_and_manager_agree_on_the_handoff():
    check.assertEqual(str(holder.HANDOFF), service.HANDOFF)
    check.assertEqual(holder.PORT, service.PORT)


def test_manager_receives_the_listener(handoff):
    server, path = handoff
    with bound() as listener:
        thread = serve_once(server, listener, os.getuid())
        received = service.receive(path, port=listener.getsockname()[1], holder_uid=os.getuid())
        thread.join(timeout=5)
        with received:
            check.assertEqual(received.getsockname(), listener.getsockname())
            check.assertFalse(received.get_inheritable())


def test_only_the_manager_uid_receives_the_listener(handoff):
    server, path = handoff
    with bound() as listener:
        thread = serve_once(server, listener, os.getuid() + 1)
        with pytest.raises(RuntimeError):
            service.receive(path, port=listener.getsockname()[1], holder_uid=os.getuid())
        thread.join(timeout=5)


@pytest.mark.parametrize("case", ["holder_uid", "port", "not_listening"])
def test_manager_refuses_an_unexpected_handoff(handoff, case):
    server, path = handoff
    with bound() as listener:
        port = listener.getsockname()[1] + (case == "port")
        uid = os.getuid() + (case == "holder_uid")
        if case == "not_listening":
            listener.shutdown(socket.SHUT_RDWR)
        thread = serve_once(server, listener, os.getuid())
        with pytest.raises((RuntimeError, OSError)):
            service.receive(path, port=port, holder_uid=uid)
        thread.join(timeout=5)


def test_port_stays_taken_after_the_manager_shut_the_listener_down():
    with bound() as listener:
        port = listener.getsockname()[1]
        listener.shutdown(socket.SHUT_RDWR)
        for family, host in ((socket.AF_INET, ""), (socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with socket.socket(family) as other:
                other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with pytest.raises(OSError, match="in use"):
                    other.bind((host, port))


@pytest.mark.parametrize("case", ["file", "file_first", "file_last", "inheritance", "validation_exit"])
def test_manager_closes_every_descriptor_of_a_rejected_handoff(handoff, monkeypatch, case):
    server, path = handoff
    with bound() as listener:
        port = listener.getsockname()[1]
        descriptors = []
        if case in ("file", "file_first", "file_last"):
            descriptors.append(os.open("/dev/null", os.O_RDONLY))
        if case != "file":
            descriptors.append(os.dup(listener.fileno()))
        if case == "file_last":
            descriptors.reverse()
        if case == "inheritance":

            def fail_inheritance(_socket, _inheritable):
                raise OSError

            monkeypatch.setattr(socket.socket, "set_inheritable", fail_inheritance)
        if case == "validation_exit":

            def interrupt_validation(_socket):
                raise SystemExit(7)

            monkeypatch.setattr(socket.socket, "getsockname", interrupt_validation)
        received = []
        recv_fds = socket.recv_fds

        def capture(*args):
            result = recv_fds(*args)
            received.extend(result[1])
            return result

        def send():
            with server.accept()[0] as connection:
                socket.send_fds(connection, [b"\0"], descriptors)

        monkeypatch.setattr(socket, "recv_fds", capture)
        thread = threading.Thread(target=send)
        thread.start()
        try:
            with pytest.raises(SystemExit if case == "validation_exit" else RuntimeError):
                service.receive(path, port=port, holder_uid=os.getuid())
            thread.join(timeout=5)
            check.assertEqual(len(received), len(descriptors))
            for descriptor in received:
                with pytest.raises(OSError):
                    os.fstat(descriptor)
        finally:
            for descriptor in descriptors + received:
                with contextlib.suppress(OSError):
                    os.close(descriptor)


@pytest.mark.parametrize("phase", ["app", "config", "server", "run", "not_started", "success"])
def test_manager_owns_listener_through_initialization_and_server_shutdown(monkeypatch, phase):
    with socket.socket() as listener:
        failure = RuntimeError("Synthetic server initialization failure")

        def fail(*_args, **_kwargs):
            raise failure

        class Server:
            started = phase != "not_started"

            def run(self, *, sockets):
                check.assertEqual(sockets, [listener])
                check.assertGreaterEqual(listener.fileno(), 0)
                if phase == "run":
                    raise failure

        monkeypatch.setattr(service, "receive", lambda: listener)
        monkeypatch.setattr(service, "create_app", fail if phase == "app" else object)
        monkeypatch.setattr(service.uvicorn, "Config", fail if phase == "config" else lambda *_a, **_k: object())
        monkeypatch.setattr(service.uvicorn, "Server", fail if phase == "server" else lambda _config: Server())
        if phase == "success":
            service.main()
        elif phase == "not_started":
            with pytest.raises(SystemExit) as error:
                service.main()
            check.assertEqual(error.value.code, 3)
        else:
            with pytest.raises(RuntimeError) as error:
                service.main()
            check.assertIs(error.value, failure)
        check.assertEqual(listener.fileno(), -1)
