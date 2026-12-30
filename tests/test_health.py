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
