"""FastAPI application entry point."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI

from decoy_sentinel.api.decoy import router
from decoy_sentinel.config import Settings
from decoy_sentinel.db import create_engine, create_session_factory, get_database_url
from decoy_sentinel.middleware.tarpit import TarpitMiddleware


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Hold the database engine and webhook client open until every event is recorded."""
    recording_tasks: set[asyncio.Task[None]] = set()
    application.state.recording_tasks = recording_tasks
    engine = create_engine(get_database_url())
    application.state.session_factory = create_session_factory(engine)
    async with httpx.AsyncClient() as client:
        application.state.http_client = client
        yield
        if recording_tasks:
            await asyncio.wait(recording_tasks)
    await engine.dispose()


async def healthz() -> dict[str, str]:
    """Report that the process is up and serving requests."""
    return {"status": "ok"}


def create_app(settings: Settings) -> FastAPI:
    """Build the app without API docs, which would reveal that it is a decoy."""
    application = FastAPI(title="decoy-oidc-sentinel", lifespan=lifespan, openapi_url=None)
    application.state.settings = settings
    application.add_middleware(
        TarpitMiddleware,
        base_delay_ms=settings.tarpit_base_delay_ms,
        max_delay_ms=settings.tarpit_max_delay_ms,
    )
    application.add_api_route("/healthz", healthz)
    application.include_router(router)
    return application


app = create_app(Settings())
