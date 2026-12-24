# Development Guide

This guide covers local setup, the test workflow, project conventions and the extension points you will touch when changing AgentGuard. For the request lifecycle and module responsibilities see [`ARCHITECTURE.md`](ARCHITECTURE.md); for the security model see [`SECURITY.md`](SECURITY.md); for exact endpoints and payloads see [`API.md`](API.md).

## 1. Prerequisites

| Tool | Version used here | Needed for |
|---|---|---|
| Python | 3.11.9 (project targets 3.11+; Docker image uses 3.12) | Backend, seeding, tests, SDK |
| pip + venv | bundled with Python | Dependency installation |
| Node.js | 22.15.0 (optional) | `node --check` syntax checks on frontend modules only; there is no build step |
| Docker + Compose v2 | optional | Container build/run (not available on the build machine - see `TESTING.md`) |
| Git | any recent version | Version control |

No external database, Redis, message broker or LLM key is required. SQLite files are created automatically.

## 2. First-time setup

### Windows (PowerShell)

Run from the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
```

Optional `.env`: copy `.env.example` to `.env` and edit. Without it, development defaults are used (including the dev-only `AGENTGUARD_SECRET` default, which is rejected when `APP_ENV=production`).

Seed and run:

```powershell
cd backend
..\.venv\Scripts\python.exe seed.py --show-keys
..\.venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

### macOS / Linux

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
./run_local.sh
```

`run_local.sh` creates `.venv` if missing, installs runtime dependencies, runs the idempotent seed and starts Uvicorn with reload on `127.0.0.1:8000`. Override with `PORT=8010 HOST=0.0.0.0 ./run_local.sh`. It is bash-only; Windows users should use the PowerShell commands.

Open <http://127.0.0.1:8000/> and sign in with a seeded operator key (`admin`, `approver`, or `auditor`) printed by `seed.py --show-keys`. API docs are at `/docs` while `DOCS_ENABLED=true`.

## 3. How seeding and databases work

- `backend/seed.py` creates the control-plane schema and idempotently seeds 3 agents, 3 operators, 21 policies, default runtime settings and generated API keys. Re-running keeps existing usable keys; it does not duplicate seed data.
- Raw keys are written to `SEEDED_KEYS_FILE` (default `backend/seeded_keys.json`) and are also printed only with `--show-keys`. Keys are stored in the control-plane DB as hashes; only prefixes are kept for display.
- The protected company database (`backend/company_system.db` by default) is seeded separately from `company_database.init_company_db`; the control-plane boot path calls it when the DB is empty. `POST /company/reset` (admin, audited) reseeds it.
- Both SQLite databases ignore WAL/SHM sidecar files via `.gitignore`. Never commit `*.db`, `seeded_keys.json`, `.env`, or `.venv`.
- To start completely fresh in development, stop the server, delete `backend/agentguard.db*`, `backend/company_system.db*` and `backend/seeded_keys.json`, then run `seed.py --show-keys` again. Existing sessions and operator keys become invalid.

### Startup checks

`config.Settings.validate()` is evaluated during app startup. Any problem is logged and the startup aborts. In production that includes a missing/too-short or default `AGENTGUARD_SECRET`, and a literal `*` in `CORS_ORIGINS`. `AUTO_SEED` defaults to off in production; with it off, seed explicitly as a release step. `AUTO_SEED=false` leaves an empty database empty by design.

## 4. Running the test suite

```powershell
# full suite from the repository root
.\.venv\Scripts\python.exe -m pytest -q backend/tests

# one file
.\.venv\Scripts\python.exe -m pytest -q backend/tests/test_gateway_decisions.py

# one test
.\.venv\Scripts\python.exe -m pytest -q "backend/tests/test_approvals.py::test_double_decision_is_rejected"
```

Tests configure their own environment in `backend/tests/conftest.py` before importing the app: `APP_ENV=test`, temporary per-run SQLite files, a generated `AGENTGUARD_SECRET`, and rate limits off by default. Each test gets a clean control-plane state, fresh seeded keys and reset LLM runtime/circuit state. No network access or provider keys are needed.

Useful fixtures (defined in `conftest.py`):

- `client` - FastAPI `TestClient`.
- `keys`, `agent_ids` - seeded raw credentials and database ids; `cs_key` / `cs_headers`, `finance_*`, `devops_*`, `admin`, `approver`, `auditor` headers.
- `gateway_call` - calls `POST /gateway/action` with given headers.
- `pending_approval` - creates a >5,000 refund that is pending approval.

Latest result and gaps: [`TESTING.md`](TESTING.md).

## 5. Repository map for day-to-day work

```text
backend/
  main.py               app factory, middleware registration, routers, SPA/static fallback, error handlers
  config.py             env settings singleton + production validation
  database.py           engine/session, SQLite PRAGMAs, init, migrations-by-create
  models.py             SQLAlchemy tables
  schemas.py            Pydantic request/response shapes
  middleware.py         pure ASGI middleware: headers/CSP, request id, body cap, rate limit, logging
  security.py           key generation/hashing, Fernet key derivation, customer tokens, masking
  auth.py               agent key auth, operator sessions, RBAC dependencies
  gateway.py            process_action pipeline, approval decide/re-auth, kill switch, metrics queries
  policy_engine.py      default-deny evaluator + condition matching
  threat_detection.py   deterministic detector
  risk_engine.py        explainable scoring and levels
  tool_registry.py      TOOL_SPECS: argument schema, permission, sensitivity, risk base
  tool_executor.py      the only tool-name -> service call mapping
  audit.py              hash-chain append/verify/query helpers
  alerts.py             alert creation, dedupe, blocked-burst alert
  routers/              one module per area, aggregated in routers/__init__.py
  ws_manager.py         WebSocket connection registry/broadcast
  ai_agent.py           planner (provider or deterministic) + reply formatting
  llm_providers.py      provider clients, circuit breaker, runtime config, policy assist, analysis narrative
  company_database.py   protected NovaCommerce SQLite DB
  mock_services/        protected service adapters used by tool_executor
  demo.py               scripted scenarios
  seed.py               idempotent seed CLI
  sdk/                  AgentGuard, AgentGuardConsole, AgentGuardError
  tests/                10 pytest modules
frontend/
  index.html            SPA shell (loads /static/js/app.js as a module)
  css/app.css           all styling (CSS custom properties)
  js/api.js             fetch wrapper, auth/error handling, request helpers
  js/ui.js              escaping, DOM helpers, formatting, notifications, modals
  js/store.js           app state / session
  js/charts.js          hand-rolled SVG charts
  js/app.js             hash router, shell, nav, view mounting
  js/views/*.js         one module per screen/view
  favicon.svg
docs/                   architecture, security, API, testing, this guide, enhancements, original README, screenshots
```

## 6. Backend conventions

- **Configuration only through `config.settings` / `os.getenv` in `config.py`.** Add a field, parse it in `Settings.from_env()`, document it in `.env.example`, and bound it there.
- **All API routes live in `backend/routers/*.py`** using `APIRouter`; register new routers in `backend/routers/__init__.py` and mount them from `create_app()` in `main.py`. Do not add routes to `main.py` directly.
- **Enforce access at the dependency level.** Use `Depends(auth.require_admin)`, `require_approver`, or `require_reader` for operator routes; `Depends(auth.authenticate_agent)` for agent-only routes. Never trust a client-supplied role, user id, approver name or customer id.
- **Never widen `get_current_user` semantics casually.** On operator endpoints, a present `Authorization: Bearer` is authoritative over a valid cookie (an invalid Bearer returns 401 rather than falling back). `GET /actions/{id}` intentionally has an additional owning-agent path.
- **Fail closed.** Unknown tool, missing permission, missing policy, invalid arguments, disabled agent, active kill switch, malformed credentials all deny. Do not add catch-all allows.
- **Do not let an LLM affect an enforcement result.** LLM code is limited to planning proposals, policy proposals, and narrative enrichment. Validation and all decisions remain deterministic Python.
- **Write an audit event for every security-relevant state change** (who did it, via `audit.record_event(...)` with the authenticated `user`). The gateway already records decisions, executions and approvals.
- **Never return raw secrets after issuance.** API keys and provider keys are only returned once at creation or accepted on config writes; list/read endpoints use prefixes/masks.
- **Errors:** raise `HTTPException(status_code=..., detail="safe message")`. Middleware and the generic exception handler sanitize unhandled errors; do not put tracebacks, SQL, or raw exceptions in `detail`.
- **Transactions:** the gateway owns the action/approval state transitions. If you add mutations around them, keep the state checks and the claim atomic (the approval decide path uses a conditional UPDATE inside a lock/session transaction; see `gateway.py`).
- **Logging:** use the module logger (`logging.getLogger("agentguard.<area>")`); never log credentials, full provider keys, or raw `Authorization` values.

## 7. Adding a new tool

The tool registry is the single source of truth for validation, permissions, policy targeting and risk baselines. A tool that exists only in `tool_executor.py` will never be callable because the gateway rejects unknown names before execution.

1. Add a `ToolSpec` entry in `TOOL_SPECS` in `backend/tool_registry.py`:
   - `name`, `resource_action` (the permission string, e.g. `refund.create`), `classification` (`PUBLIC` / `INTERNAL` / `CONFIDENTIAL` / `RESTRICTED`), `destructive`, `mutating`, `bulk`, `category`, `risk_base` (0-100 baseline) and a description.
   - Declare every argument in `args` with `ArgSpec(type, required, default, min, max, max_length, enum, pattern, description)`. Types are validated and unknown arguments are rejected.
2. Add the execution branch in `backend/tool_executor.py::execute_tool`, calling a protected service. Raise `ToolExecutionError` with a safe message for domain failures. Keep the registry re-validation at the top of `execute_tool`.
3. Grant the permission to any agent that should use it (agent `permissions` list, seeded definitions in `seed.py`, or `PATCH /agents/{id}`).
4. Add an explicit `ALLOW` (and any `REQUIRE_APPROVAL` / `DENY`) policy. Remember: no explicit allow means the call is denied even with the permission.
5. Add tests: validation (required, bounds, enum/regex, unknown fields), allowed path, denied-by-default path, approval path if relevant, and execution side effects. `GET /tools` will include the new descriptor automatically.

## 8. Adding or changing policies

Policies are data in the `policies` table, not code. Through the API under `POST /policies`, `PATCH /policies/{id}`, `DELETE /policies/{id}` (admin only), or the Policies screen.

- **Evaluation order:** kill switch -> agent status -> permission check -> gather enabled global + agent-specific policies for the tool -> match conditions -> DENY wins -> missing permission denies -> REQUIRE_APPROVAL -> explicit ALLOW -> default deny. Priority is informational only; it never lets an ALLOW beat a DENY.
- **Operators:** `always`, `gt`, `gte`, `lt`, `lte`, `eq`, `neq`, `in`, `not_in`, `contains`. Numeric operators coerce numeric string arguments; text operators use `condition_value_text`. An absent argument does not match a value condition.
- **Dry-run first:** `POST /policies/simulate` evaluates the real engine without executing or writing records. `POST /policies/assist` drafts validated proposals but never saves them; review and create them explicitly.
- **Seed policies:** `backend/seed.py` inserts the demo policies; existing installs are not migrated. Add new seed rules there if they belong in the demo baseline.

## 9. Changing risk scoring or threat detection

- `risk_engine.py` holds the explainable factors, level thresholds (`LOW < 30 <= MEDIUM < 60 <= HIGH < 80 <= CRITICAL`) and escalation behaviour. Runtime escalation threshold (`RISK_ESCALATION_THRESHOLD`, or `risk_escalation_threshold` system setting 50-101) escalates only mutating ALLOW outcomes to `REQUIRE_APPROVAL`. If you add a factor, give it a clear `explanation` and cover it in `test_gateway_decisions.py`.
- `threat_detection.py` is deterministic and rule-based. Findings have codes, categories, scores and severity. Hard-block findings force `DENY` regardless of policy. Any new rule needs positive and negative unit tests; keep benign text free of false positives. Never call a model from this module.
- Explainability is assembled in `gateway.py` (`_explainability`) and persisted; the UI reads it for the Action detail modal. Keep the stage list (`validation`, `threat_detection`, `policy`, `risk`, `final`) stable or update the frontend/test expectations.

## 10. Approval workflow changes

The decide path lives in `backend/gateway.py` (called by `routers/approvals.py`). Preserve these invariants:

- One decision per approval, atomic claim, `409` on replay/already decided, `404` unknown, `410` expired at decision time.
- Re-authorization at decide time: kill switch, agent status, permission/policy changes, argument validation and hard threat checks run again. Failure auto-denies the approval and nothing executes.
- Company data is untouched while an action is pending; only `ALLOW` executes, and only once.
- Pending duplicate submissions by the same agent with identical tool and arguments return the existing pending approval with `duplicate: true` instead of creating a second one; per-agent pending limits return DENY when exceeded.
- The deciding operator is taken from the authenticated credential, never from the request body.

## 11. Working on the optional LLM layer

`backend/llm_providers.py` centralises provider access and runtime settings. `LLM_PROVIDER` accepts `auto`, `featherless`, `anthropic`, `deterministic`, `off`.

- Keys may come from env or be set at runtime by an admin (`POST /llm/config`). Runtime keys are encrypted at rest with a Fernet key derived from `AGENTGUARD_SECRET`; they are never returned raw. Rotating the secret makes stored provider keys unreadable (re-enter them).
- Every outbound call goes through timeouts, bounded retries, and a circuit breaker (`LLM_FAILURE_THRESHOLD` failures open the circuit for `LLM_COOLDOWN_SECONDS`). Keep new provider code behind that boundary.
- Provider output is untrusted input: parse JSON strictly, validate proposal fields against the registry/allowed effects/operators, and discard invalid items. Never auto-save a proposal.
- On provider failure, planning falls back to `ai_agent`'s deterministic planner, and analysis keeps the deterministic verdict (the provider only adds a narrative). Tests mock HTTP calls; see `backend/tests/test_llm_and_ai.py`. Live provider accounts were not available during hardening - test with real keys before relying on the LLM path.
- For a new provider: add config fields in `config.py`, runtime config handling and encryption in `llm_providers.py`, selection/fallback logic, env documentation, and mocked tests covering success, malformed JSON, HTTP errors, timeouts and circuit opening.

## 12. Frontend conventions

The console is a dependency-free vanilla JavaScript ES-module SPA served from `frontend/`. There is no bundler, transpiler or build output to regenerate; edit the files and reload.

- **Routing:** hash-based, defined in `js/app.js`. Existing routes: `#/login`, `#/dashboard`, `#/agents`, `#/agents/:id`, `#/policies`, `#/sandbox`, `#/approvals`, `#/activity`, `#/threats`, `#/audit`, `#/customer`, `#/settings`. Action detail is a modal opened from Activity, not a separate route. Add a view module under `js/views/` and register it in the router.
- **State/auth:** `js/api.js` talks to the API with `credentials: "same-origin"`; `js/store.js` holds session/user and shared state; a 401 returns the user to the login view. Operators sign in with their API key; the server sets the `HttpOnly` session cookie.
- **CSP is strict:** no inline event handlers (`onclick="..."`) and no inline `style="..."` attributes. Wire events with `addEventListener` and toggle CSS classes / CSS custom properties. The server's CSP (`script-src 'self'`, `style-src 'self'`, no `unsafe-inline`) will silently break anything inline.
- **Escaping:** always render dynamic data through `escapeHtml` / the DOM-building helpers in `js/ui.js`. Never concatenate API data into `innerHTML` without escaping. Screens show action arguments, tool output, audit messages and chat replies - all are untrusted strings.
- **Charts:** `js/charts.js` draws inline SVG from real API data (`/system/metrics`, `/system/status`). No external chart library or CDN.
- **Keep the demo honest:** show pending/executed states as returned by the API; do not fake decisions in the UI. The Sandbox and Customer Chat views call the real endpoints.
- **Syntax check:** `node --check frontend/js/app.js` (and each other module) catches parse errors; there is no lint step configured.

If a change requires adding a new API call, use the helper in `js/api.js` rather than raw `fetch` scattered in views, so error handling and the request-id header stay consistent.

## 13. Debugging

- **Health:** `GET /health/live` (process up) and `GET /health/ready` (control-plane and company DB checks). A failing readiness probe returns `503`.
- **Logs:** set `LOG_LEVEL=DEBUG` for development. Startup logs configuration problems from `Settings.validate()`. Request IDs are attached to logs/responses as `X-Request-ID`; include that id when tracing a failing call.
- **Console/API calls:** `/docs` is available in development. For quick calls, use operator Bearer keys or log in and reuse the cookie. Remember a Bearer header is authoritative on operator endpoints.
- **Sandbox vs real:** use `POST /policies/simulate` or `#/sandbox` to see policy, threat and risk output. `POST /demo/run/{scenario}` runs scripted demo scenarios through the real pipeline.
- **Docker:** `docker compose config` validates the compose file. On Windows, ensure Docker Desktop is running before `docker compose up --build`; at hardening time the daemon was unavailable, so the image has not been built in this environment.

## 14. Security review checklist for changes

Before committing a change that touches auth, policy, gateway, approvals, audit or middleware, confirm:

- [ ] New endpoints have an explicit role dependency and appear in `docs/API.md`.
- [ ] Input is validated (Pydantic schema or `tool_registry`) and errors do not leak internals.
- [ ] No secret is logged, returned after creation, or stored in plaintext.
- [ ] Policy decisions still fail closed and DENY precedence is preserved.
- [ ] Approval decisions remain atomic and re-authorized at execution time.
- [ ] State changes write an audit event with the acting identity.
- [ ] Tests cover both the allowed and denied paths, including a negative/abuse case where relevant.
- [ ] `pytest -q backend/tests` passes; if the full run is not practical, run the affected modules and say so explicitly.

## 15. Git and release hygiene

- `.gitignore` excludes `.venv/`, `*.db`, `*.db-wal`, `*.db-shm`, `seeded_keys.json`, `.env` (except `.env.example`), `__pycache__/`, test caches and local logs. Check `git status` before every commit; never stage a database, key file, env file or virtualenv.
- Commit messages should describe the security or functional intent. Do not rewrite published history or force-push.
- For production: set `APP_ENV=production`, generate a strong `AGENTGUARD_SECRET`, set an explicit `CORS_ORIGINS` if a separate browser origin calls the API, terminate TLS in front of Uvicorn, set `AUTO_SEED=false` after seeding, keep `DOCS_ENABLED=false` unless needed, and follow the checklist in [`SECURITY.md`](SECURITY.md).
