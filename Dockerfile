FROM python:3.15.3-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a AS build

WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src
RUN python -m venv --without-pip /opt/venv \
    && pip --python /opt/venv/bin/python install --no-cache-dir .

FROM python:3.15.3-slim-trixie@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Everything stays owned by root, so the app cannot modify its own code
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY pyproject.toml ./
COPY migrations ./migrations

# Numeric, so that orchestrators can verify that it is not root
USER 10001:10001

EXPOSE 8080
# Responses held by the tarpit must not use up the 10 seconds Cloud Run allows for a shutdown
CMD ["uvicorn", "decoy_sentinel.main:app", "--host", "0.0.0.0", "--port", "8080", \
    "--no-server-header", "--timeout-graceful-shutdown", "1"]
