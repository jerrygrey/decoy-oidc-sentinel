"""FastAPI application entry point."""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from http import HTTPStatus

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from decoy_sentinel.alerts import MAX_CONCURRENT_ALERTS
from decoy_sentinel.api.decoy import record_unknown_path, router
from decoy_sentinel.config import Settings
from decoy_sentinel.db import create_engine, create_session_factory, get_database_url
from decoy_sentinel.middleware.tarpit import BYPASSED_PATH, TarpitMiddleware
from decoy_sentinel.server_logs import protect_server_logs

SHUTDOWN_TIMEOUT_SECONDS: int = 8  # Cloud Run kills the container after 10

logger: logging.Logger = logging.getLogger(__name__)


async def _finish_recording(recording_tasks: set[asyncio.Task[None]]) -> None:
    """Wait for events and alerts, abandoning any that would hold up the shutdown for too long."""
    if not recording_tasks:
        return
    _, unfinished = await asyncio.wait(recording_tasks, timeout=SHUTDOWN_TIMEOUT_SECONDS)
    if not unfinished:
        return
    logger.warning("Abandoned %d unfinished events and alerts at shutdown", len(unfinished))
    for task in unfinished:
        task.cancel()
    await asyncio.wait(unfinished)


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Hold the database engine and webhook client open while events are being recorded."""
    recording_tasks: set[asyncio.Task[None]] = set()
    application.state.recording_tasks = recording_tasks
    application.state.pending_alerts = set()
    application.state.alert_slots = asyncio.Semaphore(MAX_CONCURRENT_ALERTS)
    engine = create_engine(get_database_url())
    application.state.session_factory = create_session_factory(engine)
    async with httpx.AsyncClient() as client:
        application.state.http_client = client
        yield
        await _finish_recording(recording_tasks)
    await engine.dispose()


async def healthz() -> dict[str, str]:
    """Report that the process is up and serving requests."""
    return {"status": "ok"}


async def reject_request(request: Request, error: HTTPException) -> JSONResponse:
    """Answer in the decoy's own error format, because FastAPI's default one is recognisable."""
    status = HTTPStatus(error.status_code)
    if error.status_code == HTTPStatus.NOT_FOUND:
        await record_unknown_path(request)
    elif (
        error.status_code == HTTPStatus.METHOD_NOT_ALLOWED
        and request.scope["path"] != BYPASSED_PATH
    ):
        # The path's own handler records it like any other method, but its response is not used
        await request.scope["endpoint"](request)
    return JSONResponse(
        {"error": status.name.lower(), "error_description": status.phrase},
        status_code=status,
        headers=error.headers,
    )


def create_app(settings: Settings) -> FastAPI:
    """Build the app without API docs, which would reveal that it is a decoy."""
    application = FastAPI(
        title="decoy-oidc-sentinel",
        lifespan=lifespan,
        openapi_url=None,
        redirect_slashes=False,  # a redirect would not be recorded
    )
    application.state.settings = settings
    application.add_middleware(
        TarpitMiddleware,
        base_delay_ms=settings.tarpit_base_delay_ms,
        max_delay_ms=settings.max_tarpit_delay_ms,
    )
    application.exception_handler(HTTPException)(reject_request)
    application.add_api_route("/healthz", healthz)
    application.include_router(router)
    return application


protect_server_logs()
app: FastAPI = create_app(Settings())
