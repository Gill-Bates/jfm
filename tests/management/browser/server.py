#!/usr/bin/env python3
#
# tests/management/browser/server.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""A real manager over TLS with a temporary database and a synthetic broker, steered through stdin."""

import json
import socket
import sys
import threading
import time
from pathlib import Path

import uvicorn

from app.broker.errors import Status
from app.broker.protocol import CORE_ENGINES, ENGINES
from app.manager import app as app_module
from app.manager.access import SYSTEM
from app.manager.app import create_app
from app.manager.broker import BrokerReply, BrokerUnavailableError
from app.manager.store import DomainCommand
from tests.management.test_management_api import DkimBroker


class SteeredBroker(DkimBroker):
    down = False

    def observe_service(self, service):
        if self.down:
            raise BrokerUnavailableError
        reply = super().observe_service(service)
        if service == "clamav":
            reply.result.update(state="failed", desired="enabled")
        return reply

    def observe_engines(self):
        if self.down:
            raise BrokerUnavailableError
        states = dict.fromkeys(CORE_ENGINES, "running") | {"dovecot": "failed", "rspamd": "starting"}
        return BrokerReply(Status.SUCCEEDED, None, states, None)

    def observe_generation(self, engine):
        # A generation no database record knows, as after a restore.
        result = {"engine": engine, "generation": 1, "desired_revision": 1, "manifest_digest": "0" * 64}
        return BrokerReply(Status.SUCCEEDED, None, result, None)

    def ownership(self):
        if self.down:
            raise BrokerUnavailableError
        return super().ownership()


def report_certificate(app, broker, *, failed):
    report = {"certificate_state": "failed", "certificate_error": "port80_unreachable"}
    broker.certificate = report if failed else {}
    app.state.claim_observer.invalidate()


def steer(app, broker, offset):
    for line in sys.stdin:
        match line.strip():
            case "broker-down":
                broker.down = True
                app.state.claim_observer.invalidate()
                app.state.service_observer.invalidate()
            case "dkim-down" | "dkim-lose" as command:
                setattr(broker, "dkim_down" if command == "dkim-down" else "lose_dkim", True)
            case "certificate-failed" | "certificate-pending" as command:
                report_certificate(app, broker, failed=command == "certificate-failed")
            case "incomplete":
                app.state.store.acting(SYSTEM).note_setup(
                    app.state.store.acting(SYSTEM).setup_draft()["version"], completed_revision=None
                )
            case "change":
                app.state.store.acting(SYSTEM).create_tenant("one", "One")
                app.state.store.acting(SYSTEM).add_domain(DomainCommand("one", "domain", "example.test", 0, "request"))
            case "hold":
                app.state.worker.stop()
            case "transfer":
                store, now = app.state.store.acting(SYSTEM), int(app.state.clock()) + 4000
                while job := store.lease_job(now=now, lease_seconds=30):
                    store.complete_job(job.job_id, job.lease_token, now=now)
            case "fail":
                store, now = app.state.store.acting(SYSTEM), int(app.state.clock())
                job = store.lease_job(now=now, lease_seconds=30)
                store.defer_job(job.job_id, job.lease_token, "dovecot:staging_failed", now=now)
            case "bump":
                tenant = app.state.store.acting(SYSTEM).tenants(limit=1)[0]
                command = DomainCommand(tenant["id"], "other", "other.example.test", tenant["revision"], "bump")
                app.state.store.acting(SYSTEM).add_domain(command)
            case "expire":
                offset[0] = 13 * 3600
        sys.stdout.write("done\n")
        sys.stdout.flush()


def main() -> None:
    """Serve from the folder given as argument, which holds key.pem and cert.pem."""
    folder = Path(sys.argv[1])
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        artifacts = folder / "engine-artifacts.json"
        engines = {engine: {"version": "synthetic"} for engine in ENGINES}
        artifacts.write_text(json.dumps({"engines": engines}))
        app_module.ENGINE_ARTIFACTS = artifacts
        url = f"https://127.0.0.1:{listener.getsockname()[1]}"
        app = create_app(folder / "management.sqlite")
        offset = [0]
        app.state.clock = lambda: time.time() + offset[0]
        broker = SteeredBroker()
        config = uvicorn.Config(
            app, ssl_keyfile=folder / "key.pem", ssl_certfile=folder / "cert.pem", log_level="warning"
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]})
        thread.start()
        while not server.started:
            time.sleep(0.05)
        app.state.broker = broker
        sys.stdout.write(f"{url}\n")
        sys.stdout.flush()
        try:
            steer(app, broker, offset)
        finally:
            server.should_exit = True
            thread.join()


if __name__ == "__main__":
    main()
