# Decoy-OIDC-Sentinel

A decoy OpenID Connect provider that attracts reconnaissance, credential stuffing and token tampering,
records every attempt, and makes each one slower than the last. Nothing legitimate should ever call
it, so every request is a signal. Using Python 3.15, FastAPI, async SQLAlchemy, PostgreSQL, Docker, 
Terraform on Google Cloud.

## Architecture

```mermaid
flowchart LR
    attacker([Attacker]) --> tarpit[Tarpit middleware<br/>counts the source]
    tarpit --> routes[Decoy routes<br/>classify the request]
    routes -. background task .-> db[(PostgreSQL)]
    routes -. background task .-> webhook[Alert webhook]
    routes --> hold[Hold the response] --> attacker
```

Recording starts before the response is delayed, so the evidence survives even if the attacker
gives up waiting.

### Deception

The decoy poses as an internal identity provider, `https://sso.corp.internal`. No credential or token
is ever accepted.

| Route | Answer | Recorded as |
|---|---|---|
| `/.well-known/openid-configuration`, `/.well-known/jwks.json` | Plausible metadata, and a real RSA public key whose private half was discarded | `OIDC_PROBE` |
| `/oauth/authorize`, `/oauth/logout` | OAuth error, never a redirect | `OIDC_PROBE` |
| `/oauth/userinfo` | Bearer challenge | `OIDC_PROBE` or `JWT_TAMPER` |
| `/oauth/token`, `/oauth/introspect`, `/oauth/revoke` | OAuth error, such as `invalid_client` | `CREDENTIAL_STUFFING` |
| `/api/v1/internal/admin/users`, `/api/v1/internal/config` | Bearer challenge | `ADMIN_ENUMERATION` or `JWT_TAMPER` |
| Any other path | `404` in the decoy's own error format | `PATH_ENUMERATION` or `JWT_TAMPER` |

Bearer tokens are classified without being trusted: `alg: none`, injected keys (`jku`, `jwk`, `x5c`,
`x5u`), privileged claims, expired tokens and malformed ones all count as `JWT_TAMPER`. The attacker
only sees an ordinary `invalid_token` error.

Every HTTP method is recorded, including unusual ones such as `PROPFIND`, which get a `405`.

The API docs are disabled, and errors use the decoy's own format, so that neither reveals FastAPI.

### Covert telemetry

Each event stores the time, source IP, method, path, user agent, threat type, tarpit delay, a SHA-256
of the payload and a preview of up to 256 characters. Nothing in the response shows that this happened.

- **Background work:** Storing and alerting run independently of each other and of the response. A
  hung database does not block an alert, and failures never reach the attacker.
- **Bounded input:** At most 16 KB of a body is read, for at most 10 seconds.
- **Safe to store and display:** Control characters are stripped and lengths are capped before storage.
  Queries are parameterised.
- **Fewer secrets:** Outside the admin routes, query values are dropped and previews leave out passwords,
  client secrets and tokens. The admin routes keep the query string and the start of the body, so treat
  the database as sensitive.
- **Bounded alerts:** Alerts only go to the configured URL, with a 3-second timeout, 50 at a time. More
  than 5,000 pending alerts are dropped, but their events are still stored.

### Progressive cost imposition

A source's first request is answered at once. The second waits 500 ms, and the delay then doubles with
each request up to 30 seconds:

```
delay = min(TARPIT_BASE_DELAY_MS × 2^(previous requests − 1), MAX_TARPIT_DELAY_MS)
```

The limits keep the tarpit from being turned against the decoy:

| Limit | Value | Prevents |
|---|---|---|
| Tracked sources | 10,000, oldest forgotten first | Memory exhaustion by many addresses |
| Held responses | 500 in total, 20 per source | Connection exhaustion; further responses are sent at once |
| IPv6 grouping | By /64, then by /48 after 64 requests | Escaping the delay by rotating addresses |

The source is the peer address, never a client-supplied `X-Forwarded-For`. Counters are held in memory,
so they are separate for each instance and reset by a restart.

## Quickstart

Requires Docker with Compose. This starts PostgreSQL, applies the migrations and serves the decoy at
`http://localhost:8080`, reachable only from your own machine:

```bash
docker compose up --build --detach
curl http://localhost:8080/healthz
```

The database accepts connections without a password, so use this setup only locally. To delete it
together with the recorded events:

```bash
docker compose down --volumes
```

## Attack simulations

Run these against your local decoy, in one Bash shell. Turn the tarpit off first to avoid waiting:

```bash
TARPIT_BASE_DELAY_MS=0 docker compose up --detach
DECOY=http://localhost:8080
b64url() { printf '%s' "$1" | base64 | tr -d '=\n' | tr '/+' '_-'; }
```

**Reconnaissance** returns the discovery metadata:

```bash
curl -i "$DECOY/.well-known/openid-configuration"
```

**Credential stuffing** returns `401 invalid_client`. The client ID is recorded, the secret is not:

```bash
curl -i "$DECOY/oauth/token" -u billing-api:hunter2 -d grant_type=client_credentials
```

**Admin enumeration** returns `401 unauthorized`:

```bash
curl -i "$DECOY/api/v1/internal/admin/users"
```

**An unsigned token** (`alg: none`) returns `401 invalid_token`:

```bash
TOKEN="$(b64url '{"alg":"none"}').$(b64url '{"sub":"admin","exp":4102444800}')."
curl -i "$DECOY/api/v1/internal/admin/users" -H "Authorization: Bearer $TOKEN"
```

**Key injection with an admin role** also returns `401 invalid_token`. The `jku` URL is never fetched:

```bash
HEADER="$(b64url '{"alg":"RS256","jku":"https://attacker.example/jwks.json"}')"
CLAIMS="$(b64url '{"sub":"svc-deploy","roles":["admin"],"exp":4102444800}')"
curl -i -X PUT "$DECOY/api/v1/internal/config" \
  -H "Authorization: Bearer $HEADER.$CLAIMS.c2ln" -d '{"debug":true}'
```

See what was recorded:

```bash
docker compose exec database psql -U postgres -c \
  'SELECT threat_type, path, payload_preview FROM intrusion_events ORDER BY timestamp'
```

```
     threat_type     |               path                |                       payload_preview
---------------------+-----------------------------------+--------------------------------------------------------------
 OIDC_PROBE          | /.well-known/openid-configuration |
 CREDENTIAL_STUFFING | /oauth/token                      | {"grant_type": "client_credentials", "client_id": "billing-api"}
 ADMIN_ENUMERATION   | /api/v1/internal/admin/users      | {"jwt": "MISSING", "alg": null, "expired": false, "suspicious": []}
 JWT_TAMPER          | /api/v1/internal/admin/users      | {"jwt": "ALG_NONE", "alg": "none", "expired": false, "suspicious": ["alg", "sub"]}
 JWT_TAMPER          | /api/v1/internal/config           | {"jwt": "SUSPICIOUS_CLAIMS", "alg": "RS256", "expired": false, "suspicious": ["jku", "roles"], "body": "{\"debug\":true}"}
```

**Persistence** is what the tarpit punishes. Turn it back on and repeat a request:

```bash
docker compose up --detach
for attempt in 1 2 3 4 5; do
  curl -s -o /dev/null -w '%{http_code} after %{time_total}s\n' "$DECOY/.well-known/jwks.json"
done
```

The five responses take about 0, 0.5, 1, 2 and 4 seconds.

## Configuration

| Variable | Required | Purpose |
|---|---|---|
| `DATABASE_URL` | Yes | Database to record events in, such as `postgresql://user:password@host/name?sslmode=require` |
| `ALERT_WEBHOOK_URL` | No | Where to send a JSON alert for every event |
| `TARPIT_BASE_DELAY_MS` | No | Delay for a source's second request, doubled for each later one (default 500) |
| `MAX_TARPIT_DELAY_MS` | No | Longest delay (default 30000) |
| `ALLOW_SQLITE_FALLBACK` | No | Set to `true` in local development to use `./db.sqlite3` when `DATABASE_URL` is unset |

## Deployment

### Google Cloud

`infra/gcp` runs the decoy on Cloud Run:

```mermaid
flowchart LR
    internet([Internet]) --> run[Cloud Run<br/>public, 0 to 2 instances]
    sa[Runtime service account] -. identity of .-> run
    secrets[Secret Manager<br/>database-url, alert-webhook-url] --> run
    run --> db[(PostgreSQL<br/>not managed here)]
    run --> webhook[Alert webhook<br/>not managed here]
    run --> logs[Cloud Logging]
```

- **Exposure:** Anyone can call the service without Google credentials. It is named `oidc-provider`,
  because the name is part of the public URL.
- **Least privilege:** The service account can read the two secrets and write logs, nothing else.
- **Secrets:** Terraform creates the secrets but not their values, which would otherwise end up in its
  state.
- **Bounded cost:** At most two instances run, each with 1 CPU and 512 MiB.
- **Tarpit capacity:** Each instance accepts 1,000 concurrent requests, more than the 500 responses the
  tarpit may hold. The 60-second timeout exceeds the longest delay.
- **Source addresses:** The client address is taken only from Cloud Run's own proxy.
- **Environments:** In `prod`, the service and secrets are protected from deletion.

You need Terraform 1.17, a project with the Cloud Run, Secret Manager, IAM and Cloud Resource Manager
APIs enabled, a Cloud Storage bucket for the state, a PostgreSQL database and the container image in a
registry that Cloud Run can pull from. Use a separate project and bucket for each environment, and set
the variables in `variables.tf`.

Both secrets need a value before the service can start, so create them first:

```bash
cd infra/gcp
terraform init -backend-config="bucket=$STATE_BUCKET"
terraform apply -target=google_secret_manager_secret.database_url \
  -target=google_secret_manager_secret.alert_webhook_url
gcloud secrets versions add database-url --project="$PROJECT_ID" --data-file=database-url.txt
gcloud secrets versions add alert-webhook-url --project="$PROJECT_ID" --data-file=alert-webhook-url.txt
```

The files must not end with a newline, and must not be committed. A new secret value only reaches
instances that start after it is added.

Apply the [database migrations](#other-platforms), then deploy the service:

```bash
terraform apply
```

### Other platforms

The image runs as a non-root user, listens on port 8080 and works with a read-only file system. The app
does not create tables itself, so apply the migrations, which are in the image, before starting it:

```bash
docker build -t decoy-oidc-sentinel .
docker run --rm -e DATABASE_URL decoy-oidc-sentinel alembic upgrade head
docker run --read-only --cap-drop ALL --security-opt no-new-privileges -p 8080:8080 \
  -e DATABASE_URL -e ALERT_WEBHOOK_URL decoy-oidc-sentinel
```

Behind a load balancer, set `FORWARDED_ALLOW_IPS` to the balancer's address, or every client is recorded
under the balancer's IP. Limit the size of request headers there too. If you run uvicorn without the
image, pass `--no-server-header`, because the default header reveals the software behind the decoy.

## Development

Requires Python 3.15 and [uv](https://docs.astral.sh/uv/), which installs the exact versions in
`uv.lock`. After changing the dependencies in `pyproject.toml`, run `uv lock`.

```bash
uv sync --extra dev
source .venv/bin/activate
export ALLOW_SQLITE_FALLBACK=true
alembic upgrade head
uvicorn decoy_sentinel.main:app --reload
```

### Verifying agent-written code

Much of this code is written by an AI agent. [CLAUDE.md](CLAUDE.md) tells the agent what to do,
including rules learned from earlier corrections, but instructions can be missed. The gates do not rely
on them: they are ordinary tools that judge the code, with no AI model involved, and the agent must pass
the same Python checks before it opens a pull request.

[CI](.github/workflows/ci.yml) runs on every pull request and on `main`:

| Gate | What it catches |
|---|---|
| `uv sync --locked` | Dependencies that differ from the lock file |
| `ruff check .` | Insecure calls such as `eval`, blind `except` clauses, missing annotations, commented-out code |
| `ruff format --check .` | Inconsistent formatting |
| `mypy .` | Type errors, in strict mode |
| `pylint src tests migrations` | Any remaining lint message, since the score must be 10 |
| `pytest` | Broken behaviour, and any warning |
| `docker compose up` and `/healthz` | An image, migration or startup that fails on real PostgreSQL |
| `terraform fmt`, `init` and `validate` | Invalid configuration or changed provider versions |

The tests turn the security rules into checks. For example, they assert that submitted secrets are not
stored, control characters are stripped, tracked sources stay bounded, the API docs are not exposed, and
the migrations match the models.

The gates cannot tell whether a change is a good idea, or whether an agent weakened a test to pass. That
is left to human review of each pull request. For a failing gate to block a merge, the `checks`, `image`
and `terraform` jobs must be required by a branch protection rule on `main`.

To run the Python checks locally:

```bash
ruff check .
ruff format --check .
mypy .
pylint src tests migrations
pytest
```

One test needs PostgreSQL and is skipped unless `TEST_POSTGRES_URL` points to a server. It rolls back
everything it does.
