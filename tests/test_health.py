"""Tests for the health check endpoint and unrouted requests."""

import pytest
from httpx import ASGITransport, AsyncClient

from decoy_sentinel.main import app


async def test_healthz_returns_ok() -> None:
    """GET /healthz responds 200 with an ok status."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.parametrize(
    ("method", "path", "status_code", "error", "description"),
    [
        ("GET", "/unknown", 404, "not_found", "Not Found"),
        ("POST", "/healthz", 405, "method_not_allowed", "Method Not Allowed"),
    ],
)
async def test_errors_do_not_reveal_the_framework(
    method: str, path: str, status_code: int, error: str, description: str
) -> None:
    """Unrouted requests get the decoy's error format instead of FastAPI's."""
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.request(method, path)

    assert response.status_code == status_code
    assert response.json() == {"error": error, "error_description": description}
