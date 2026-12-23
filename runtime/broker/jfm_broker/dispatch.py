#!/usr/bin/env python3
#
# runtime/broker/jfm_broker/dispatch.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Authorization, idempotency and execution of one parsed request."""

import logging
import threading
import time
from typing import Any

from .config import Config
from .errors import BrokerError, Code, Reason, RecordedError, Status
from .fsutil import UnsafePathError
from .generations import Generations
from .journal import Journal, Record
from .policy import authorize
from .protocol import Operation, Request, Response
from .services import Services

log = logging.getLogger("jfm_broker")


class Dispatcher:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._generations = Generations(config)
        self._services = Services(config)
        # One mutation at a time: the expectation checks and the switch must not interleave.
        self._lock = threading.Lock()
        self._journal: Journal

    def start(self) -> None:
        """Prepare broker directories, close interrupted operations and re-apply service intents."""
        self._generations.prepare()
        self._journal = Journal(self._config.state_dir)
        for uid, record in list(self._journal.records()):
            if record.status is None:
                self._recover(uid, record)
        for service in self._services.restore():
            log.warning("service=%s event=restore_failed", service)

    def _recover(self, uid: int, record: Record) -> None:
        """Report success only when the interrupted install is observably active."""
        if record.operation == Operation.GENERATION_INSTALL:
            try:
                observed = self._generations.observe(record.params["engine"])
            except BrokerError:
                observed = {}
            if (
                observed.get("generation") == record.params["generation"]
                and observed.get("manifest_digest") == record.params["artifact"]["digest"]
            ):
                record.status, record.result = Status.SUCCEEDED, observed
        if record.status is None:
            self._journal.interrupted(record)
        self._journal.save(uid, record)

    def handle(self, uid: int, request: Request) -> Response:
        try:
            authorize(self._config, uid, request.operation)
            return self._route(uid, request)
        except BrokerError as error:
            return Response(request.request_id, error.status, error=error)

    def _route(self, uid: int, request: Request) -> Response:
        params = request.params
        match request.operation:
            case Operation.GENERATION_OBSERVE:
                result = self._generations.observe(params["engine"])
            case Operation.SERVICE_OBSERVE:
                result = self._services.observe(params["service"])
            case Operation.OPERATION_GET:
                owner = None if uid == self._config.admin_uid else uid
                return self._recorded(request, self._journal.find(owner, params["operation_id"]))
            case Operation.GENERATION_INSTALL | Operation.SERVICE_SET_STATE:
                return self._mutate(uid, request)
            case _:
                raise BrokerError(Reason.OPERATION_IS_NOT_AVAILABLE_IN_THIS_VERSION)
        return Response(request.request_id, Status.SUCCEEDED, result=result)

    def _mutate(self, uid: int, request: Request) -> Response:
        deadline = time.monotonic() + request.deadline_ms / 1000
        if not self._lock.acquire(timeout=request.deadline_ms / 1000):
            raise BrokerError(Reason.ANOTHER_CHANGE_IS_RUNNING, retry="same_key")
        try:
            record = self._journal.lookup(uid, request)
            if record is None:
                record = self._execute(uid, request, deadline)
            return self._recorded(request, record)
        finally:
            self._lock.release()

    def _execute(self, uid: int, request: Request, deadline: float) -> Record:
        record = self._journal.start(uid, request)
        params = request.params
        try:
            result: dict[str, Any]
            if request.operation == Operation.GENERATION_INSTALL:
                result = self._generations.install(uid, params, deadline)
            else:
                result = self._services.set_state(params["service"], params["state"], params["revision"])
            record.status, record.result = Status.SUCCEEDED, result
        except BrokerError as error:
            record.status = error.status
            record.error = {"code": error.code, "message": error.message, "retry": error.retry}
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, UnsafePathError) as error:
            # The type only: exception text can carry caller data.
            log.warning("operation=%s event=internal_error type=%s", request.operation, type(error).__name__)
            record.status = Status.UNCERTAIN
            record.error = {"code": Code.INTERNAL_ERROR, "message": "internal error", "retry": "after_observe"}
        self._journal.save(uid, record)
        log.info("uid=%d operation=%s status=%s", uid, request.operation, record.status)
        return record

    @staticmethod
    def _recorded(request: Request, record: Record) -> Response:
        if record.status is None:
            return Response(request.request_id, Status.ACCEPTED, operation_id=record.operation_id)
        error = None
        if record.error is not None:
            error = RecordedError(record.error)
        return Response(request.request_id, Status(record.status), record.operation_id, record.result, error)
