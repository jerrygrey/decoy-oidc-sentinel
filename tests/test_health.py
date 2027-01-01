"""Tests for the health check endpoint."""

from httpx import ASGITransport, AsyncClient

from decoy_sentinel.main import app


async def test_healthz_returns_ok() -> None:
    """GET /healthz responds 200 with an ok status."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


async def test_errors_do_not_reveal_the_framework() -> None:
    """Unsupported methods get the decoy's error format instead of FastAPI's."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/healthz")

    assert response.status_code == 405
    assert response.json() == {
        "error": "method_not_allowed",
        "error_description": "Method Not Allowed",
    }
