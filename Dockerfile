FROM astral/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

FROM python:3.15.3-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build

COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    UV_PYTHON_DOWNLOADS=never

# The app itself is not installed, because its build tools are not in the lock file
WORKDIR /build
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-install-project --no-cache

FROM python:3.15.3-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONPATH=/app/src \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Everything stays owned by root, so the app cannot modify its own code
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
COPY migrations ./migrations

# Numeric, so that orchestrators can verify that it is not root
USER 10001:10001

EXPOSE 8080
# Responses held by the tarpit must not use up the 10 seconds Cloud Run allows for a shutdown
CMD ["uvicorn", "decoy_sentinel.main:app", "--host", "0.0.0.0", "--port", "8080", \
    "--no-server-header", "--timeout-graceful-shutdown", "1"]
