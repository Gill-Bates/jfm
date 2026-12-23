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
from http.client import HTTPException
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
        for service in self._services.restore():
            log.warning("service=%s event=restore_failed", service)
        for uid, record in list(self._journal.records()):
            if record.status in (None, Status.ACCEPTED):
                self._recover(uid, record)

    def _recover(self, uid: int, record: Record) -> None:
        """Close a pending record from what is observable; the caller holds the lock or is starting."""
        status = Status.UNCERTAIN
        if record.operation == Operation.SERVICE_SET_STATE:
            self._recover_service(record)
        if record.operation == Operation.GENERATION_INSTALL:
            try:
                observed = self._generations.observe(record.params["engine"])
            except BrokerError, OSError, ValueError:
                observed = None
            if observed is not None:
                requested = record.params["generation"]
                # A newer active generation may have superseded this one after it was active.
                if observed["generation"] <= requested:
                    status = Status.FAILED
                if (
                    observed["generation"] == requested
                    and observed["manifest_digest"] == record.params["artifact"]["digest"]
                ):
                    record.status, record.result = Status.SUCCEEDED, observed
        if record.status is None:
            self._journal.interrupted(record, status)
        try:
            self._journal.save(uid, record)
        except OSError:
            log.warning("uid=%d event=recovery_not_recorded", uid)

    def _recover_service(self, record: Record) -> None:
        observed = self._services.observe(record.params["service"])
        if observed["revision"] == record.params["revision"] and observed["desired"] == record.params["state"]:
            desired = "running" if record.params["state"] == "enabled" else "disabled"
            if observed["state"] == desired:
                record.status, record.result, record.error = Status.SUCCEEDED, observed, None
                return
            if observed["state"] in {"pending_enable", "pending_disable"}:
                record.status, record.result, record.error = Status.ACCEPTED, observed, None
                return
        record.result = None
        self._journal.interrupted(record, Status.UNCERTAIN)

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
                return self._recorded(request, self._find(uid, params["operation_id"]))
            case Operation.GENERATION_INSTALL | Operation.SERVICE_SET_STATE:
                return self._mutate(uid, request)
            case _:
                raise BrokerError(Reason.OPERATION_IS_NOT_AVAILABLE_IN_THIS_VERSION)
        return Response(request.request_id, Status.SUCCEEDED, result=result)

    def _find(self, uid: int, operation_id: str) -> Record:
        owner, record = self._journal.locate(None if uid == self._config.admin_uid else uid, operation_id)
        # A free lock means nothing executes, so a pending record was left behind.
        if record.status in (None, Status.ACCEPTED) and self._lock.acquire(blocking=False):
            try:
                owner, record = self._journal.locate(owner, operation_id)
                if record.status in (None, Status.ACCEPTED):
                    self._recover(owner, record)
            finally:
                self._lock.release()
        return record

    def _mutate(self, uid: int, request: Request) -> Response:
        deadline = time.monotonic() + request.deadline_ms / 1000
        if not self._lock.acquire(timeout=request.deadline_ms / 1000):
            raise BrokerError(Reason.ANOTHER_CHANGE_IS_RUNNING, retry="same_key")
        try:
            record = self._journal.lookup(uid, request)
            if record is None:
                return self._execute(uid, request, deadline)
            if record.status in (None, Status.ACCEPTED):
                self._recover(uid, record)
            return self._recorded(request, record)
        finally:
            self._lock.release()

    def _execute(self, uid: int, request: Request, deadline: float) -> Response:
        try:
            record = self._journal.start(uid, request)
        except OSError as error:
            raise BrokerError(
                Reason.OPERATION_COULD_NOT_BE_RECORDED, status=Status.FAILED, retry="after_observe"
            ) from error
        try:
            self._perform(uid, request, record, deadline)
        except Exception:
            # Anything unforeseen still closes the record; the server logs the type and drops the connection.
            self._unexpected(record)
            self._journal.save(uid, record)
            raise
        try:
            self._journal.save(uid, record)
        except OSError:
            log.warning("operation=%s event=outcome_not_recorded", request.operation)
            error = BrokerError(Reason.OUTCOME_WAS_NOT_RECORDED, status=Status.UNCERTAIN, retry="after_observe")
            return Response(request.request_id, error.status, record.operation_id, error=error)
        log.info("uid=%d operation=%s status=%s", uid, request.operation, record.status)
        return self._recorded(request, record)

    @staticmethod
    def _unexpected(record: Record) -> None:
        record.status, record.result = Status.UNCERTAIN, None
        record.error = {"code": Code.INTERNAL_ERROR, "message": "internal error", "retry": "after_observe"}

    def _perform(self, uid: int, request: Request, record: Record, deadline: float) -> None:
        params = request.params
        try:
            result: dict[str, Any]
            if request.operation == Operation.GENERATION_INSTALL:
                result = self._generations.install(uid, params, deadline)
            else:
                result = self._services.set_state(params["service"], params["state"], params["revision"], deadline)
            pending = request.operation == Operation.SERVICE_SET_STATE and result.get("state") in {
                "pending_enable",
                "pending_disable",
            }
            record.status, record.result = Status.ACCEPTED if pending else Status.SUCCEEDED, result
        except BrokerError as error:
            record.status = error.status
            record.error = {"code": error.code, "message": error.message, "retry": error.retry}
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            RuntimeError,
            MemoryError,
            HTTPException,
            UnsafePathError,
        ) as error:
            # The type only: exception text can carry caller data.
            log.warning("operation=%s event=internal_error type=%s", request.operation, type(error).__name__)
            self._unexpected(record)

    @staticmethod
    def _recorded(request: Request, record: Record) -> Response:
        if record.status is None:
            return Response(request.request_id, Status.ACCEPTED, operation_id=record.operation_id)
        error = None
        if record.error is not None:
            error = RecordedError(record.error)
        return Response(request.request_id, Status(record.status), record.operation_id, record.result, error)
