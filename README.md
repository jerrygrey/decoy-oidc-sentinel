# decoy-oidc-sentinel

A decoy OpenID Connect service that attracts hostile requests and records them. Nothing legitimate
should ever call it.

## Configuration

| Variable | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | Yes | Database to record events in, such as `postgresql://user:password@host/name?sslmode=require` |
| `ALERT_WEBHOOK_URL` | No | Where to send a JSON alert for every event |
| `TARPIT_BASE_DELAY_MS` | No | Delay after a source's first request, doubled for each later one (default 500) |
| `MAX_TARPIT_DELAY_MS` | No | Longest delay (default 30000) |
| `ALLOW_SQLITE_FALLBACK` | No | Set to `true` in local development to use `./db.sqlite3` when `DATABASE_URL` is unset |

## Local development

Requires Python 3.15.

```bash
pip install -e '.[dev]'
export ALLOW_SQLITE_FALLBACK=true
alembic upgrade head
uvicorn decoy_sentinel.main:app --reload
```

## Deployment

Run `alembic upgrade head` before starting the app, which does not create tables itself. Start
uvicorn with `--no-server-header`, because the default header reveals the software behind the decoy.

Behind a load balancer, also set `--forwarded-allow-ips` to the balancer's address, or every client
is recorded under the balancer's IP. Limit the size of request headers there too.

## Checks

```bash
ruff check .
ruff format --check .
mypy .
pylint src tests migrations
pytest
```

One test needs PostgreSQL and is skipped unless `TEST_POSTGRES_URL` points to a server. It rolls
back everything it does.
