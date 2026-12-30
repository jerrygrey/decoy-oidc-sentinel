"""FastAPI application entry point."""

from fastapi import FastAPI

app = FastAPI(title="decoy-oidc-sentinel")


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """Report that the process is up and serving requests."""
    return {"status": "ok"}
