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
from app.manager.settings import Settings

check = unittest.TestCase()
SETTINGS = {"JFM_PUBLIC_URL": "https://mail.example.test", "JFM_TRUSTED_PROXIES": ""}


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
            holder.serve(server, listener, SETTINGS, uid)

    thread = threading.Thread(target=answer)
    thread.start()
    return thread


def test_holder_and_manager_agree_on_the_handoff():
    check.assertEqual(str(holder.HANDOFF), service.HANDOFF)
    check.assertEqual(holder.PORT, service.PORT)


def test_manager_receives_the_listener_and_settings(handoff):
    server, path = handoff
    with bound() as listener:
        thread = serve_once(server, listener, os.getuid())
        received, settings = service.receive(path, port=listener.getsockname()[1], holder_uid=os.getuid())
        thread.join(timeout=5)
        with received:
            check.assertEqual(received.getsockname(), listener.getsockname())
            check.assertFalse(received.get_inheritable())
            check.assertEqual(settings, SETTINGS)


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


def test_undecodable_settings_are_passed_on_for_the_manager_to_refuse(tmp_path):
    (tmp_path / "public-url").write_bytes(b"https://mail\xff.example.test")
    (tmp_path / "trusted-proxies").write_bytes(b"\xff")
    values = holder.read_settings(tmp_path)
    with pytest.raises(ValueError, match="JFM_"):
        Settings.from_env(values)


def test_port_stays_taken_after_the_manager_shut_the_listener_down():
    with bound() as listener:
        port = listener.getsockname()[1]
        listener.shutdown(socket.SHUT_RDWR)
        for family, host in ((socket.AF_INET, ""), (socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
            with socket.socket(family) as other:
                other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                with pytest.raises(OSError, match="in use"):
                    other.bind((host, port))
