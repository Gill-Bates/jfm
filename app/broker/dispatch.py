#!/usr/bin/env python3
#
# app/broker/dispatch.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Authorization, idempotency and execution of one parsed request."""

import logging
import math
import threading
import time
from http.client import HTTPException
from typing import Any

from .antivirus import Antivirus
from .certificates import Certificates
from .config import Config
from .dkim import DkimKeys
from .errors import BrokerError, Code, Reason, RecordedError, Status
from .fsutil import UnsafePathError
from .generations import Generations
from .journal import Journal, Record
from .ownership import Ownership
from .policy import authorize
from .protocol import Operation, Request, Response
from .services import Services
from .setup import Setup

log = logging.getLogger("jfm_broker")
_SETUP_CHANGES = (Operation.SETUP_INSTALL, Operation.SETUP_SEAL)
_CERTIFICATE_CHANGES = (Operation.CERTIFICATE_PUBLISH, Operation.CERTIFICATE_REPORT)


class Dispatcher:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._generations = Generations(config)
        self._services = Services(config)
        self._antivirus = Antivirus(config, self._services)
        self._dkim = DkimKeys(config, self._generations)
        self._ownership = Ownership(config.state_dir / "ownership")
        self._certificates = Certificates(config)
        self._setup = Setup(config.state_dir, self._ownership, self._services, self._certificates, config)
        # One mutation at a time: the expectation checks and the switch must not interleave.
        self._lock = threading.Lock()
        self._journal: Journal

    def start(self) -> None:
        """Prepare broker directories, close interrupted operations and re-apply service intents."""
        self._generations.prepare()
        self.expire_claim()
        self._dkim.prepare()
        try:
            self._setup.complete_marker()
        except (OSError, UnsafePathError) as error:
            log.warning("event=setup_marker_not_completed type=%s", type(error).__name__)
        self._certificates.prepare()
        try:
            self._antivirus.prepare()
        except (OSError, UnsafePathError) as error:
            log.warning("event=antivirus_settings_not_prepared type=%s", type(error).__name__)
        try:
            self._services.prepare()
        except (OSError, UnsafePathError) as error:
            log.warning("event=scanner_rule_not_prepared type=%s", type(error).__name__)
        self._journal = Journal(self._config.state_dir)
        for service in self._services.restore():
            log.warning("service=%s event=restore_failed", service)
        for uid, record in list(self._journal.records()):
            if record.status in (None, Status.ACCEPTED):
                self._recover(uid, record)
        self.sweep_keys()
        self.refresh_certificate()

    def expire_claim(self) -> None:
        self._ownership.expire()

    def reconcile_services(self) -> None:
        """Activate the scanner rule once the scanner answers; a running change postpones it."""
        if not self._lock.acquire(blocking=False):
            return
        try:
            self._services.reconcile()
            self._reconcile_mail()
        except (OSError, ValueError, KeyError, TypeError) as error:
            log.warning("event=scanner_rule_not_reconciled type=%s", type(error).__name__)
        finally:
            self._lock.release()

    def sweep_keys(self) -> bool:
        """Delete expired retired keys; False if a running change holds the lock."""
        if not self._lock.acquire(blocking=False):
            return False
        try:
            self._dkim.sweep()
        except (BrokerError, OSError, ValueError, TypeError, KeyError, AttributeError, UnsafePathError) as error:
            log.warning("event=dkim_sweep_failed type=%s", type(error).__name__)
        finally:
            self._lock.release()
        return True

    def refresh_certificate(self) -> None:
        self.reconcile_services()
        self._refresh_pair()

    def _refresh_pair(self) -> None:
        """Pick up the operator's pair; a running change postpones it to the next call."""
        if not self._lock.acquire(blocking=False):
            return
        try:
            self._refresh_certificate(math.inf)
        finally:
            self._lock.release()

    def _refresh_certificate(self, deadline: float) -> None:
        try:
            self._setup.refresh_manual_certificate(deadline)
        except (BrokerError, OSError, ValueError, UnsafePathError) as error:
            log.warning("event=certificate_refresh_failed type=%s", type(error).__name__)
        self._reconcile_mail()
        self._certificates.log_expiry(self._setup.target())

    def _reconcile_mail(self) -> None:
        try:
            self._setup.reconcile()
        except BrokerError, OSError, ValueError, UnsafePathError:
            log.warning("event=mail_runtime_not_reconciled")
            try:
                self._services.close_mail()
            except BrokerError:
                log.warning("event=mail_runtime_not_closed")

    def _recover(self, uid: int, record: Record) -> None:
        """Close a pending record from what is observable; the caller holds the lock or is starting."""
        status = Status.UNCERTAIN
        if record.operation == Operation.SERVICE_SET_STATE:
            self._recover_service(record)
        if record.operation in (Operation.DKIM_GENERATE, Operation.DKIM_RETIRE):
            status = self._recover_dkim(uid, record)
        if record.operation in (*_SETUP_CHANGES, *_CERTIFICATE_CHANGES):
            status = self._recover_record(record)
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
                    if self._reload(record.params["engine"]):
                        record.status, record.result = Status.SUCCEEDED, observed
                    else:
                        status = Status.FAILED
        if record.status is None:
            self._journal.interrupted(record, status)
        try:
            self._journal.save(uid, record)
        except OSError:
            log.warning("uid=%d event=recovery_not_recorded", uid)
        self._reconcile_mail()

    def _recover_dkim(self, uid: int, record: Record) -> Status:
        try:
            result = self._dkim.recover(record.operation, uid, record.key, record.params)
        except BrokerError, OSError, ValueError, UnsafePathError:
            return Status.UNCERTAIN
        if result is None:
            return Status.FAILED
        record.status, record.result, record.error = Status.SUCCEEDED, result, None
        return Status.SUCCEEDED

    def _recover_record(self, record: Record) -> Status:
        """Setup and certificate changes show their effect in the broker's own files."""
        try:
            match record.operation:
                case Operation.CERTIFICATE_PUBLISH:
                    result = self._certificates.recover_publish(record.params, self._setup.target())
                case Operation.CERTIFICATE_REPORT:
                    result = self._certificates.recover_report(record.params)
                case _:
                    result = self._setup.recover(record.operation, record.params)
        except BrokerError, OSError, ValueError, UnsafePathError:
            return Status.UNCERTAIN
        if result is None:
            return Status.FAILED
        record.status, record.result, record.error = Status.SUCCEEDED, result, None
        return Status.SUCCEEDED

    def _reload(self, engine: str) -> bool:
        program = self._config.reload_programs.get(engine)
        return program is None or self._services.reload(program)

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
            manual = (
                uid == self._config.manager_uid
                and request.operation == Operation.CERTIFICATE_PUBLISH
                and self._setup.target() is not None
                and self._setup.tls_mode() == "manual"
            )
            if not manual:
                authorize(self._config, uid, request.operation)
            return self._route(uid, request)
        except BrokerError as error:
            return Response(request.request_id, error.status, error=error)

    def _route(self, uid: int, request: Request) -> Response:
        params = request.params
        match request.operation:
            case Operation.CLAIM_CONSUME:
                # The root-owned receipt handles replay; raw tokens never enter the journal.
                result = self._ownership.consume(params["token"], request.idempotency_key or "")
            case Operation.SETUP_OBSERVE:
                result = self._setup.observe()
                if uid == self._config.cert_uid:
                    result["acme"] = self._setup.acme()
            case Operation.GENERATION_OBSERVE:
                result = self._generations.observe(params["engine"])
            case Operation.SERVICE_OBSERVE:
                result = self._services.observe(params["service"])
            case Operation.ANTIVIRUS_OBSERVE:
                result = self._antivirus.observe()
            case Operation.ENGINE_OBSERVE:
                result = self._services.observe_engines()
            case Operation.DKIM_OBSERVE:
                result = self._dkim.observe(params.get("after"))
            case Operation.OPERATION_GET:
                return self._recorded(request, self._find(uid, params["operation_id"]))
            case (
                Operation.GENERATION_INSTALL
                | Operation.SERVICE_SET_STATE
                | Operation.ANTIVIRUS_CONFIGURE
                | Operation.ANTIVIRUS_UPDATE
                | Operation.DKIM_GENERATE
                | Operation.DKIM_RETIRE
                | Operation.SETUP_INSTALL
                | Operation.SETUP_SEAL
                | Operation.CERTIFICATE_PUBLISH
                | Operation.CERTIFICATE_REPORT
            ):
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
            if request.operation in (*_SETUP_CHANGES, *_CERTIFICATE_CHANGES) and not self._final(record):
                # A temporary failure is not an outcome: the same key runs again.
                self._recover(uid, record)
                if not self._final(record):
                    return self._execute(uid, request, deadline)
            elif record.status in (None, Status.ACCEPTED):
                self._recover(uid, record)
            return self._recorded(request, record)
        finally:
            self._lock.release()

    @staticmethod
    def _final(record: Record) -> bool:
        """Success, and for certificates also a lasting refusal; setup repeats every refusal."""
        if record.status == Status.SUCCEEDED:
            return True
        lasting = record.status == Status.REJECTED and record.error is not None and record.error["retry"] == "never"
        return lasting and record.operation in _CERTIFICATE_CHANGES

    def _execute(self, uid: int, request: Request, deadline: float) -> Response:
        if request.operation in _SETUP_CHANGES:
            self._setup.check(request.operation, request.params)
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
            match request.operation:
                case Operation.GENERATION_INSTALL:
                    result = self._generations.install(
                        uid, params, deadline, validate_signing=self._dkim.validate_signing
                    )
                case Operation.DKIM_GENERATE:
                    result = self._dkim.generate(uid, record.key, params, deadline)
                case Operation.DKIM_RETIRE:
                    result = self._dkim.retire(params)
                case Operation.SETUP_INSTALL:
                    result = self._setup.install(params)
                    self._refresh_certificate(deadline)
                case Operation.CERTIFICATE_PUBLISH:
                    result = self._setup.publish_certificate(uid, params, deadline)
                case Operation.CERTIFICATE_REPORT:
                    result = self._setup.report_certificate(params)
                case Operation.SETUP_SEAL:
                    result = self._setup.seal()
                case Operation.ANTIVIRUS_CONFIGURE | Operation.ANTIVIRUS_UPDATE:
                    result = self._antivirus.apply(request.operation, params)
                case _:
                    result = self._services.set_state(params["service"], params["state"], params["revision"], deadline)
            self._reconcile_mail()
            pending = request.operation == Operation.SERVICE_SET_STATE and result.get("state") in {
                "pending_enable",
                "pending_disable",
            }
            record.status, record.result = Status.ACCEPTED if pending else Status.SUCCEEDED, result
            if request.operation == Operation.GENERATION_INSTALL and not self._reload(params["engine"]):
                log.warning("operation=%s event=reload_failed", request.operation)
                # Failed, not uncertain: the manager installs again and the journal can evict the record.
                record.status, record.result = Status.FAILED, None
                record.error = {
                    "code": Code.INTERNAL_ERROR,
                    "message": "engine reload failed",
                    "retry": "after_observe",
                }
        except BrokerError as error:
            record.status = error.status
            record.error = {"code": error.code, "message": error.message, "retry": error.retry}
            recoverable = request.operation == Operation.CERTIFICATE_PUBLISH and uid == self._config.manager_uid
            record.error["retry"] = "same_key" if recoverable and error.code == Code.ARTIFACT_REJECTED else error.retry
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
