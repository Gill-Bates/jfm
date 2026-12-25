#!/usr/bin/env python3
#
# app/manager/app.py
# Copyright (C) 2026 Gill-Bates http://github.com/Gill-Bates
# SPDX-License-Identifier: MPL-2.0
#

"""Manager application: liveness, administrator authentication and a default-deny boundary."""

import asyncio
import time
from contextlib import AsyncExitStack, asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.broker.service import ENGINE_ARTIFACTS, engine_versions

from .access import SYSTEM, Need, RefusalError, requires
from .admin_api import audit_router, users_router
from .api import dashboard_router, settings_router, setup_router
from .api import refused as management_refused
from .api import router as management_router
from .auth import ThrottledError, observe_ownership, router
from .auth_store import AuthStore
from .broker import BrokerClient
from .database import DATABASE, close_store, open_store
from .dns_monitor import DnsMonitor
from .guard import Guard
from .management import Management, ManagementError
from .observer import BrokerObserver
from .outbox import OutboxDispatcher, build_dispatcher
from .passwords import HasherBusyError, Passwords
from .planner import Planner
from .settings import Settings
from .setup import SetupWizard, suggested_host_name
from .web import pages, status
from .worker import Worker


async def _refused(_request: Request, error: RefusalError) -> JSONResponse:
    headers = {"retry-after": str(error.retry_after)} if isinstance(error, ThrottledError) else None
    return JSONResponse({"detail": error.detail}, status_code=error.status, headers=headers)


async def _busy(_request: Request, _error: HasherBusyError) -> JSONResponse:
    return JSONResponse({"detail": "Busy; try again"}, status_code=503, headers={"retry-after": "1"})


async def _invalid(_request: Request, _error: RequestValidationError) -> JSONResponse:
    # FastAPI's default reply echoes the input, which may be a password or token.
    return JSONResponse({"detail": "Invalid request"}, status_code=422)


async def _wait_owned(task):
    cancelled = None
    while True:
        try:
            return await asyncio.shield(task), cancelled
        except asyncio.CancelledError as error:
            if task.cancelled():
                raise
            # Repeated cancellation must not detach an acquisition or advance teardown early.
            cancelled = error


async def _finish_thread(function, *args):
    result, cancelled = await _wait_owned(asyncio.create_task(asyncio.to_thread(function, *args)))
    if cancelled is not None:
        raise cancelled
    return result


@asynccontextmanager
async def _owned(function, close, *args):
    resource, cancelled = await _wait_owned(asyncio.create_task(asyncio.to_thread(function, *args)))
    try:
        if cancelled is not None:
            raise cancelled
        yield resource
    finally:
        await _finish_thread(close, resource)


async def _start_monitor(resources, app, store, worker, now):
    monitor = app.state.dns_monitor = DnsMonitor(store.acting(SYSTEM), app.state.broker, now)

    async def stop_monitor():
        if monitor.alive:
            await _finish_thread(monitor.stop)

    resources.push_async_callback(stop_monitor)
    store.on_commit = lambda: (worker.wake(), monitor.wake())
    monitor.start()


def create_app(database_path: Path = DATABASE, settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        def clear_state():
            for name in (
                "store",
                "broker",
                "auth",
                "claim_observer",
                "passwords",
                "management",
                "setup",
                "service_observer",
                "worker",
                "dns_monitor",
            ):
                with suppress(KeyError):
                    delattr(app.state, name)

        async with AsyncExitStack() as resources:
            resources.callback(clear_state)
            store = await resources.enter_async_context(_owned(open_store, close_store, database_path))
            app.state.store = store
            app.state.broker = BrokerClient()
            app.state.auth = AuthStore(store, database_path.parent)
            await _finish_thread(app.state.auth.ensure_marker)
            app.state.claim_observer = BrokerObserver(observe_ownership)
            passwords = await resources.enter_async_context(_owned(Passwords, Passwords.close))
            app.state.passwords = passwords
            app.state.management = Management(store, passwords)
            app.state.setup = SetupWizard(app.state.management)

            def dispatcher() -> OutboxDispatcher:
                versions = engine_versions(ENGINE_ARTIFACTS)
                planner = Planner(store.acting(SYSTEM), versions, lambda: int(app.state.clock()))
                return build_dispatcher(app.state.broker, planner)

            def now() -> float:
                return app.state.clock()

            app.state.service_observer = BrokerObserver(status.observe_services)
            worker = app.state.worker = Worker(store.acting(SYSTEM), dispatcher, now)
            started = False

            async def stop_worker():
                # start() can raise either before starting or after a thread acquired ownership.
                if started or worker.alive:
                    await _finish_thread(worker.stop)

            resources.push_async_callback(stop_worker)
            worker.start()
            started = True
            await _start_monitor(resources, app, store, worker, now)
            yield

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    # None reads the stored values for every request; a fixed value is for local development and tests.
    app.state.settings = settings
    app.state.clock = time.time
    app.state.host_suggestion = suggested_host_name
    app.add_middleware(Guard, state=app.state)
    app.add_exception_handler(RefusalError, _refused)
    app.add_exception_handler(HasherBusyError, _busy)
    app.add_exception_handler(RequestValidationError, _invalid)
    app.add_exception_handler(ManagementError, management_refused)
    app.include_router(router)
    app.include_router(management_router)
    app.include_router(settings_router)
    app.include_router(dashboard_router)
    app.include_router(setup_router)
    app.include_router(users_router)
    app.include_router(audit_router)
    pages.install(app)

    @app.get("/health/live")
    @requires(Need.PUBLIC)
    async def live() -> dict[str, str | bool]:
        return {"manager": "alive", "mail": "unknown", "production_ready": False}

    return app
