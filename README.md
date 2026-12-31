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

Requires Python 3.15 and [uv](https://docs.astral.sh/uv/), which installs the exact versions in
`uv.lock`. After changing the dependencies in `pyproject.toml`, run `uv lock`.

```bash
uv sync --extra dev
source .venv/bin/activate
export ALLOW_SQLITE_FALLBACK=true
alembic upgrade head
uvicorn decoy_sentinel.main:app --reload
```

To run the container image with PostgreSQL instead, use Docker Compose. It applies the migrations and
serves the decoy at `http://localhost:8080`, reachable only from your own machine:

```bash
docker compose up --build --detach
docker compose exec database psql -U postgres -c 'SELECT * FROM intrusion_events'
```

Every request counts towards the tarpit, so set `TARPIT_BASE_DELAY_MS=0` to avoid delays while
testing. `docker compose down --volumes` also deletes the recorded events.

## Deployment

Run `alembic upgrade head` before starting the app, which does not create tables itself. Start
uvicorn with `--no-server-header`, because the default header reveals the software behind the decoy.

Behind a load balancer, also set `--forwarded-allow-ips` to the balancer's address, or every client
is recorded under the balancer's IP. Limit the size of request headers there too.

### Container image

The image runs as a non-root user, listens on port 8080 and works with a read-only file system. It
also contains the migrations:

```bash
docker build -t decoy-oidc-sentinel .
docker run --rm -e DATABASE_URL decoy-oidc-sentinel alembic upgrade head
docker run --read-only --cap-drop ALL --security-opt no-new-privileges -p 8080:8080 \
  -e DATABASE_URL -e ALERT_WEBHOOK_URL decoy-oidc-sentinel
```

To set the trusted load balancer address in a container, use the `FORWARDED_ALLOW_IPS` variable.

### Google Cloud

`infra/gcp` runs the decoy on Cloud Run as a public service. It needs Terraform 1.17, a project with
the Cloud Run, Secret Manager, IAM and Cloud Resource Manager APIs enabled, a Cloud Storage bucket
for the state, a PostgreSQL database and the container image in a registry that Cloud Run can pull
from. Use a separate project and bucket for each environment, and set the variables in
`variables.tf`.

Both secrets need a value before the service can start, so create them first:

```bash
cd infra/gcp
terraform init -backend-config="bucket=$STATE_BUCKET"
terraform apply -target=google_secret_manager_secret.database_url \
  -target=google_secret_manager_secret.alert_webhook_url
gcloud secrets versions add database-url --project="$PROJECT_ID" --data-file=database-url.txt
gcloud secrets versions add alert-webhook-url --project="$PROJECT_ID" --data-file=alert-webhook-url.txt
terraform apply
```

The files must not end with a newline, and must not be committed. A new secret value only reaches
instances that start after it is added.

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
