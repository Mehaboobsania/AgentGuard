# Testing

## Latest results

Command (from the repository root, Windows 11, Python 3.11.9, pytest 8.4.2):

```powershell
.venv\Scripts\python.exe -m pytest -q backend/tests
```

Result (run 2026-12-24):

```text
179 passed, 4 warnings in 116.94s (0:01:56)
```

The 4 warnings are deprecation notices emitted by the test client library, not failures:

- 1 x `StarletteDeprecationWarning` from `fastapi.testclient` about using `httpx` instead of `httpx2`
- 3 x `DeprecationWarning` from Starlette's `TestClient` about per-request `cookies=` arguments on the WebSocket tests

No application warnings are emitted. An earlier full run before the final test additions reported 110 passed (the suite has since grown to 179).

## Coverage by file

| File | Tests | What it locks down |
|---|---:|---|
| `test_auth_rbac.py` | 28 | Agent key authentication (valid, missing, malformed, wrong, revoked, expired, disabled/inactive agent, body `agent_id` mismatch), credential lifecycle (issue, list without secrets, revoke), operator login/session/logout, cookie attributes, invalid/revoked sessions, role matrix for every admin/approver/auditor boundary (401 vs 403), Bearer-vs-cookie precedence, audit events for login/logout |
| `test_gateway_decisions.py` | 21 | ALLOW with execution, default-deny for a permission-holding agent without an explicit allow, explicit DENY precedence over ALLOW regardless of priority, missing permission, unknown tool, disabled agent, per-agent kill switch, condition boundaries (`<= 5000` vs `> 5000`, string-vs-number normalisation), risk-based escalation to approval, approval pending leaves company DB untouched, explainability stage order and contents, duplicate pending submission, approval queue cap, execution failure fail-closed |
| `test_threat_detection.py` | 38 | Unit tests for every instruction rule (`PI-OVERRIDE`, `PI-SYSTEM-OVERRIDE`, `PI-ROLEPLAY`, `PI-SECRET-EXTRACTION`, `PI-DELIMITER`, `PI-EXFILTRATION`, `PI-DESTRUCTIVE`, `MI-BYPASS`, `MI-COERCION`), zero-width and base64/encoded payloads, benign text not flagged, argument rules (`SQLI`, `PATH-TRAVERSAL`, `CMD-INJECTION`, `ARG-NULL-BYTE`, `AMOUNT-ANOMALY`, `AMOUNT-HIGH`, `BULK-LIMIT`, `SENSITIVE-DATA` with Luhn, `ARG-OVERSIZED`), cross-customer IDOR, score/level thresholds, and gateway integration (hard blocks deny even with an ALLOW policy, create alerts, leave data untouched, non-block findings escalate mutating actions) |
| `test_approvals.py` | 15 | Queue listing and detail, role access (auditor cannot decide), approve executes once and returns the result, second decision returns 409 (approve and deny), deny never executes, 404 unknown approval, expiry returns 410 and is audited, re-authorization failures (kill switch on, agent disabled, policy removed/changed, threat hard block) auto-deny and execute nothing, pending queue limit, duplicate pending reuse, audit records carry the deciding operator's user id |
| `test_customer_chat.py` | 15 | `/chat/session` scoping, token required via header or body, expired/tampered token rejected, mismatched body `customer_id` returns 403, cross-customer IDOR blocked, profile/orders/small refund allowed, large refund creates a pending approval without touching the wallet, prompt-injection export blocked, profile endpoint authorization (token vs operator, 401/403/404), company overview and table allowlist (bad table 400), admin-only reset audited, `/customers/export` 404 stub, `/customers/{id}` operator-only |
| `test_llm_and_ai.py` | 26 | Featherless envelope validation and circuit breaker, retry/timeout/error handling, Anthropic path, provider selection/fallback, deterministic planner rules, plan sanitisation, policy assist validation of proposals (never saved), deterministic threat analysis, mocked narrative analysis merge, `/agent/run` through the real gateway, demo scenarios, SDK `AgentGuard` and `AgentGuardConsole` flows (login, approve, audit, permission errors, HTTP error mapping) |
| `test_ws_alerts_system.py` | 11 | WebSocket unauthenticated rejection (4401) and invalid cookie, authenticated connect + `connected` event + ping/pong + live broadcast + revocation after logout; threat alert creation/filtering/acknowledgement (role checks, 409 repeat, 404, audit user id), burst alert and dedupe helper; health probes; system status and metrics derived from real activity; admin-only kill switch (blocks gateway, audited); runtime settings validation and audit; tools catalogue (21 tools); SPA/docs/static serving and uniform 404 |
| `test_http_hardening.py` | 9 | Security headers and CSP on `/`, API, `/static` and middleware-generated errors; CSP exemption on docs paths; request-ID echo and unsafe value regeneration; login/chat/gateway/writes rate limits (429 + `Retry-After`); 413 on declared oversized `Content-Length` and on chunked bodies without a `Content-Length`; sanitized 500 JSON via a probe FastAPI app |
| `test_security_helpers.py` | 8 | Key generation format, hash/mask helpers, Fernet encryption round-trip and tamper failure, customer token sign/verify, tamper and expiry, production config validation (default secret, wildcard CORS, invalid env), production auto-seed default off |
| `test_audit.py` | 8 | Chain linkage and verification across gateway/approval/login/alert activity, detection of modified event content, relinked-chain tampering, deleted event, swapped events, filtered listing, JSON/CSV export, role access and bad `format` rejection |
| **Total** | **179** | |

The test files live in `backend/tests/`. The four original hackathon test files (`test_company_db_and_chatbot.py`, `test_featherless_integration.py`, `test_gateway_pipeline.py`, `test_security.py`, 32 tests) were replaced by these files; the original versions are preserved in git history at commit `f15b4b7` (and earlier).

## How the tests are isolated

`backend/tests/conftest.py` sets environment variables *before* importing the application:

- `APP_ENV=test`
- `DATABASE_URL`, `COMPANY_DATABASE_URL`, `SEEDED_KEYS_FILE` point into a per-run temporary directory
- a test `AGENTGUARD_SECRET`, `AUTO_SEED=false`, `RATE_LIMIT_ENABLED=false` by default (hardening tests re-enable limits), `LOG_LEVEL=CRITICAL`

Each test gets a freshly seeded control-plane database and freshly generated agent/operator keys (`keys`, `agent_ids`, role-header fixtures). `clean_state` resets runtime settings, the rate limiter, LLM runtime configuration and circuit breakers. Company database state is reset where mutations occur. Tests use FastAPI's `TestClient`; the application lifespan is exercised where needed by the WebSocket and lifecycle paths.

Because every test starts from a fresh seed, keys and IDs are unique per test and tests do not depend on execution order.

### No external services

- No test requires network access or LLM API keys.
- Provider HTTP is replaced with monkeypatched `_http_request` / client stubs returning representative Featherless/Anthropic payloads, including malformed JSON, missing `choices`, HTTP 500, timeouts and open-circuit cases.
- The offline deterministic planner is the default in tests (`LLM_PROVIDER=auto` with no keys configured).

## Frontend verification

The console was exercised in a real browser (Chrome) against a local dev server (`uvicorn` on `127.0.0.1:8011`, temp databases, seeded data). Nineteen screenshots were captured from that session and are committed under [`docs/assets/screenshots/`](assets/screenshots/):

| # | File | Screen / flow |
|---|---|---|
| 01 | `01-login.png` | Sign-in page |
| 02 | `02-dashboard.png` | Security overview with counters and charts |
| 03 | `03-agents.png` | Agents list |
| 04 | `04-agent-detail.png` | Agent detail with kill switch and credentials |
| 05 | `05-policies.png` | Policy list and editor |
| 06 | `06-policy-simulator.png` | Policy simulator result |
| 07 | `07-sandbox.png` | AI Sandbox |
| 08 | `08-sandbox-large-refund.png` | Large refund parked as `REQUIRE_APPROVAL` |
| 09 | `09-sandbox-injection.png` | Prompt injection blocked (`DENY`) |
| 10 | `10-approvals.png` | Approvals queue |
| 11 | `11-approval-after.png` | Approval executed |
| 12 | `12-activity.png` | Action activity list |
| 13 | `13-action-detail.png` | Action detail with explainability |
| 14 | `14-audit.png` | Audit trail with chain verification |
| 15 | `15-threats.png` | Threat center / alerts |
| 16 | `16-customer-chat.png` | Customer portal chat |
| 17 | `17-customer-injection.png` | Customer injection attempt blocked |
| 18 | `18-customer-profile.png` | Customer profile view |
| 19 | `19-settings.png` | Settings (kill switch, limits, providers) |

Static checks performed on the frontend sources:

- Every JavaScript module under `frontend/` passes `node --check` (Node 22.15.0, ES module syntax).
- No inline `style="..."` attributes and no inline `on*=` event handlers are generated in `frontend/index.html` or `frontend/js/**` (required by the strict CSP).
- `frontend/index.html` references only local assets (`/static/css/app.css`, `/static/js/app.js`, `/favicon.svg`).

## Not verified in this environment

Be aware of these gaps when evaluating the project:

1. **Docker runtime.** The Docker daemon was not available on the build machine (`dockerDesktopLinuxEngine` pipe missing), so the image was not built and containers were not started. `docker compose config --quiet` was run with a placeholder `AGENTGUARD_SECRET` and exited `0`, confirming compose syntax and interpolation. The `Dockerfile.backend` follows standard `python:3.12-slim` multi-step setup but has not been executed here.
2. **Live LLM providers.** No Featherless or Anthropic API keys were available. All provider code paths were exercised with mocks only (request shape, envelope validation, retries, timeouts, circuit breaker, fallback, narrative merge, policy assist validation). Real provider accounts, model behaviour and rate limits are untested.
3. **Performance and concurrency at scale.** Suite-level correctness is tested; no load, soak or multi-worker tests were run. SQLite and the in-memory rate limiter are single-node by design (see `SECURITY.md` limitations).
4. **External scanner / penetration test.** No third-party penetration test or dependency audit (e.g. `pip-audit`) was run as part of this work.

## Reproducing

```powershell
# from the repository root, with .venv prepared
.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest -q backend/tests

# a single module
.venv\Scripts\python.exe -m pytest -q backend/tests/test_threat_detection.py

# a single test
.venv\Scripts\python.exe -m pytest -q "backend/tests/test_approvals.py::test_approval_queue_detail_and_role_access"

# coverage (pytest-cov, if installed separately)
.venv\Scripts\python.exe -m pytest backend/tests --cov=backend --cov-report=term-missing
```

On macOS/Linux use `.venv/bin/python` instead. If the interpreter exits with an unusual status code during shutdown on Windows after printing the summary, rely on the pytest summary line.
