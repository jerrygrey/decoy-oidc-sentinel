# Agent Instructions
Read this entire file before starting any task.

## Tech Stack
- Python with FastAPI, SQLAlchemy (async), Pydantic, pytest, httpx
- Docker (non-root), Docker Compose (PostgreSQL)
- GitHub Actions for CI
- Terraform (GCP, Secret Manager, IAM)

## Scope & Planning

### Plan first
Outline a brief, step-by-step plan before editing files on multi-step tasks.

### Surgical diffs
Change one logical slice at a time; every modified line must trace directly to the user request.

### Strict scope
Touch only required files—never refactor working adjacent code or run unrequested formatting sweeps.

### Flag, don't fix
Note unrelated bugs or improvements in your response or a `TODO`; do not alter unrelated code.

### Git & PR workflow
Create a feature branch and open a Pull Request for review when completing changes—never push directly to `main`.

### Dependency hygiene
Register any new package ecosystem (e.g., `pip`, `docker`, `terraform`, `github-actions`) in `.github/dependabot.yml` for automated security updates.

## Code Quality

### Keep it simple
Write the simplest working solution; avoid premature abstractions, speculative wrappers, and over-engineering.

### Reuse & match patterns
Check existing helpers first and follow the project's established naming, layout, and conventions.

### Zero clutter
Leave no dead code, unused imports, commented-out blocks, or redundant comments.

### Explicit over dense
Prefer plain loops and named intermediate variables over nested comprehensions, ternary chains, or long fluent calls.

### Strict typing
Annotate all function parameters, return types, and module-level variables (`mypy --strict`).

### Safe error handling
Catch specific exceptions only; log sanitized, structured errors internally and return generic decoy responses without stack traces.

### Small units
Keep functions focused on one task and modules single-responsibility.

## Code Quality
- **Match existing patterns:** Follow current conventions, naming, and structure.
- **Keep it simple:** Write the simplest working solution. No premature abstractions or speculative wrappers.
- **Reuse first:** Check for existing helpers and components before creating new ones.
- **No clutter:** Leave zero dead code, unused imports, commented-out blocks, or obvious comments.
- **Readability:** Avoid dense inline Python such as multi-part comprehensions, nested expressions, and long chained calls; use plain loops and named steps instead.
- **Typed:** Every function must have full Python type annotations.
- **Handle all errors:** Never catch broad `Exception` silently, log structured errors safely without leaking stack traces to HTTP responses.

## Security & Safety
This service (`decoy-oidc-sentinel`) is an intentionally exposed cyber-deception sensor designed to attract hostile reconnaissance, credential stuffing, and token-tampering attacks. **Assume 100% of incoming traffic is malicious.** Never allow attacker-controlled input to compromise the host, exhaust system resources, poison logs, or pivot to internal infrastructure.

### Zero Trust on All External Input
   - Never trust HTTP headers (`X-Forwarded-For`, `User-Agent`, `Authorization`), query parameters, path segments, cookies, or request bodies.
   - Enforce strict maximum payload sizes (e.g., reject or truncate request bodies > 16 KB before full parsing) to prevent memory exhaustion / OOM DoS attacks.
   - Parse untrusted JSON, Base64, and JWT segments defensively; catch specific parsing errors and return realistic decoy responses—never unhandled `500` errors.

### Database & Injection Hardening
   - Use SQLAlchemy parameterized ORM statements exclusively. Never interpolate or concatenate strings into SQL queries (`text()` with f-strings is strictly forbidden).
   - Truncate and strip control characters from all stored fields (`user_agent`, `path`, `payload_preview`) before persistence.

### Log Forging & Injection Prevention
   - Never write raw attacker strings directly to stdout/application logs without escaping newlines (`\r`, `\n`) and ANSI control characters (prevents CRLF log injection and terminal escape attacks).
   - Never log environment secrets (`DATABASE_URL`, `ALERT_WEBHOOK_URL`, API keys).

### SSRF & Outbound Network Isolation
   - Outbound webhook alerts (`ALERT_WEBHOOK_URL`) must only use statically configured environment URLs—never derive outbound URLs from request headers or payloads.
   - Enforce strict timeouts (e.g., `timeout=3.0`) on all `httpx` outbound calls and run them in background tasks so slow or failing webhooks never block or crash request handling.

### Resource Exhaustion & Tarpit Safety
   - Cap progressive tarpit delays (`MAX_TARPIT_DELAY_MS`) and cap in-memory IP tracking structures (use bounded LRU/TTL caches, never unbounded Python `dict`s) so attackers cannot exhaust RAM via IP spoofing.
   - Never execute `eval()`, `exec()`, `pickle.loads()`, `yaml.load()`, or `subprocess` calls anywhere in the codebase.

### Information Disclosure Prevention
   - Disable or restrict default FastAPI `/docs`, `/redoc`, and `/openapi.json` endpoints in production mode so attackers cannot fingerprint the decoy framework.
   - Never leak Python tracebacks, internal file paths, or database error details in HTTP responses.

## Verification
After making any code changes, you run:
1. `ruff check .`
2. `ruff format --check .`
3. `mypy .`
4. `pylint src tests migrations`
5. `pytest`

Fix all errors and warnings before finishing.

### Two-strike limit
If a fix or test fails twice, stop patching, explain the root cause, and ask for input.

### Summarize concisely
Briefly explain changes, trade-offs, and edge cases.

## Never-Touch Boundaries
Never commit secrets, passwords, and API keys.

Do not modify without explicit approval:
- `.env*` files and secrets
- CI/CD, deployment, and infra configs
- Database migrations and core schemas
- Lockfiles (unless explicitly updating dependencies)

## Self-Correcting Rules Engine
This file contains a growing ruleset that improves over time. **At session start, read the entire "Learned Rules" section before doing anything.**

### How it works
1. When the user corrects you or you make a mistake, *immediately append a new rule** to the "Learned Rules" section at the bottom of this file.
2. Rules are numbered sequentially and written as clear, imperative instructions.
3. Format: N. CATEGORY Never/Always do X - because Y.
4. Categories: "[CODE]", "[ARCH]", "[TOOL]", "[PROCESS]", "[DATA]", "[UX]", "[OTHER]"
5. Before starting any task, scan all rules below for relevant constraints.
6. If two rules conflict, the higher-numbered (newer) rule wins.
7. Never delete rules. If a rule becomes obsolete, append a new rule that supersedes it.

### When to add a rule

- User explicitly corrects your output ("no. do it this way")
- User rejects a file, approach, or patten
- You hit a bug caused by a wrong assumption about this codebase
- User states a preference ("always use X", "never do Y")

### Rule format example

...
14. [CODE] Always use 'bun' instead of 'npm' - user preference, bun is installed globally.
15. [STYLE] Never add emojis to commit messages - project convention.
16. [ARCH] API routes live in src/server/routes/, not src/api/ - existing codebase pattern.
...

---

## Learned Rules
<!-- New rules are appended below this line. Do not edit above this section. -->

1. [DATA] Always store enum columns such as `threat_type` as text (`native_enum=False`), not native PostgreSQL enums.
2. [CODE] Always suppress pylint `too-few-public-methods` with an inline `# pylint: disable` comment on the class, never with a project-wide setting - because the user prefers inline comments.
