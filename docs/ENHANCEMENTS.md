# Original Hackathon Work vs. Hardening Enhancements

This document separates what came from the original HackWave 3.0 submission from what was added or changed during the production-hardening pass. It exists so reviewers, judges and future maintainers can credit the original work correctly and see exactly where each security claim comes from.

## 1. Provenance and history

| Step | Git reference | What it is |
|---|---|---|
| 1 | `58017f5` | Import of the original AgentGuard hackathon repository exactly as submitted (nested under an `agentguard/` folder, original README at the root). |
| 2 | `f15b4b7` | Repository-only restructure: flattened the nested folder to the project root and preserved the original README verbatim as [`ORIGINAL_HACKATHON_README.md`](ORIGINAL_HACKATHON_README.md). No application code was changed in this commit. |
| 3 | Hardening commits on `main` after `f15b4b7` | The work described in this document: production hardening, security controls, rewritten console, expanded tests, docs and ops files. |

The full diff of the hardening pass against the original application is therefore `git diff f15b4b7..main`. The original README is also available in history via `git show f15b4b7:README.md` (previously the shared root README before this rewrite).

Preserved identity: the project name **AgentGuard**, its gateway concept, the NovaCommerce demo domain, the customer/order/finance/DevOps agents, the customer chat + Mission Control idea, and the optional Featherless/Anthropic integrations all remain. The hardening pass extended the existing codebase rather than replacing the product with an unrelated one.

## 2. What the original hackathon project contributed

From the original repository (`f15b4b7`), unchanged in intent:

- **Product concept and naming** - AgentGuard as a security boundary between an AI agent and company systems, with the tagline and single-gateway idea.
- **Gateway pipeline design** - authenticate agent, validate, policy, risk, approval, audit, execute. The original `backend/gateway.py` (243 lines) already contained the ordered pipeline and the rule that no LLM decides ALLOW/DENY/APPROVAL.
- **Data domain and mock services** - the protected NovaCommerce SQLite company database (`company_database.py`), `mock_services/` (customer DB, payment, git, communication adapters) and the seeded customer/order/invoice/transaction/ticket records, including `cust-4821` Rohan Mehta.
- **Initial agent/policy seed** - CustomerSupportAgent, FinanceAgent and DevOpsAgent, their permission lists, and the demo policy set later expanded to 21 policies.
- **Core backend modules** - `models.py`, `schemas.py`, `database.py`, `policy_engine.py`, `risk_engine.py`, `audit.py`, `tool_executor.py`, `ws_manager.py`, `seed.py`, `demo.py`, `ai_agent.py`, `llm_providers.py`, and the SDK skeleton.
- **Original API surface** - 37 route decorators inline in `main.py`, including the gateway, actions, approvals, agents, policies, audit, system status/kill switch, tools, demo scenarios, customer chat/profile, company database endpoints, AI analysis and WebSocket.
- **Optional LLM integration idea** - Featherless.ai (OpenAI-compatible) and Anthropic SDK paths for planning, policy assist, threat narrative and chat, with deterministic fallback in `ai_agent.py`.
- **First console UI** - `frontend/index.html`, `frontend/style.css` and `frontend/app.js` with a customer chat view and an operator "Mission Control" dashboard.
- **First tests and packaging** - 32 test functions across `test_company_db_and_chatbot.py` (6), `test_featherless_integration.py` (8), `test_gateway_pipeline.py` (15) and `test_security.py` (3), plus an initial `Dockerfile.backend`, `docker-compose.yml`, `run_local.sh` and README.

## 3. Summary: before and after

| Area | Original hackathon baseline (`f15b4b7`) | Hardened repository |
|---|---|---|
| Operator authentication | None on management endpoints; only `POST /gateway/action` used `authenticate_agent`. `backend/auth.py` was 31 lines, agent-only. | Operator API keys, login/logout, server-side sessions, `HttpOnly` cookie, Bearer operator keys, three roles (`admin`, `approver`, `auditor`), dependency-enforced RBAC on every operator route. |
| Route organization | 37 route decorators inline in a ~695-line `main.py`. | 12 routers under `backend/routers/`; `main.py` is app wiring/static/error handling only. OpenAPI lists 45 API paths. |
| CORS | `allow_origins=os.getenv("CORS_ORIGINS", "*").split(",")` with `allow_credentials=True` and wildcard methods/headers. | Explicit same-origin by default, exact-origin allowlist, wildcard `*` rejected in production, config validated at startup. |
| Default policy decision | After permission check, no matching restrictive policy meant **ALLOW by default** (see original `policy_engine.py` tail: "no policy restricts this request"). | **Default deny**: an explicit matching `ALLOW` is required; DENY wins; missing permission, unknown tool, disabled agent and kill switch all deny. |
| Policy conditions | Numeric `always`/`gt`/`gte`/`lt`/`lte`/`eq` only. | Adds `neq`, `in`, `not_in`, `contains` and text conditions, numeric string coercion, descriptive conditions, and richer evaluation trace. |
| Tool argument validation | None in the gateway; `tool_executor.py` read `arguments[...]` directly and failed at runtime. | 21 tools registered in `tool_registry.py` with typed argument schemas (required/default/min/max/enum/pattern/length), strict unknown-argument rejection, and re-validation before execution. Invalid arguments become a `DENY` decision. |
| Threat detection | No deterministic detector; "threat analysis" meant calling Featherless. | `threat_detection.py` deterministic rules (prompt injection, encoded payloads, SQLi/path traversal/command injection, amount anomalies, bulk limits, sensitive data with Luhn, cross-customer IDOR, etc.) scored and hard-blocking before policy/execution. The LLM can only add narrative. |
| Risk scoring | 73-line heuristic score; no escalation tied to risk. | Explainable factor-based scoring (0-100), four levels, behavioural/velocity factors, and runtime escalation of mutating `ALLOW` to `REQUIRE_APPROVAL` at a configurable threshold (default 80). |
| Gateway response | Decision/status/score/reason only. | Adds `threat_score`, `threat_level`, bit-level decision trace, and a persisted `explainability` object (stage order, validation, threat report, policy evaluations, risk factors, overlays, behaviour). |
| Approvals | Client sent `approved_by` in the request body (default `"admin"`); `approve_action` re-checked only kill switch/agent status; plain `ValueError` -> 400; original pending status was `WAITING_APPROVAL`. | Operator identity comes from the authenticated credential (body can only carry `note`/`reason`); atomic conditional claim; replay/already-decided returns `409`; expired returns `410`; full re-authorization (kill switch, agent status, permissions, policies, argument validation, hard threats) auto-denies and returns `403`; approval queue caps; pending duplicate reuse. |
| Customer portal | `/chat/message`, `/chat/customer-profile/{id}`, `/company/*`, `/customers/{id}` had no authentication; the caller supplied any `customer_id`. | HMAC-signed, expiry-bound customer tokens from `/chat/session`; token required for chat and profile; body/route customer must match the token (`403` otherwise); cross-customer tool arguments are hard-blocked. Operator read roles may still view customer records. `/customers/export` is a `404` stub. |
| Audit log | SHA-256 hash chain with verify helper; no append lock or retry; no export; logged-in identity not applicable because there were no operators. | Appends serialized with a lock and unique-index retry; explicit UTC timestamps; canonical content hash; detailed verification (`broken_at`, `broken_seq`, `events_checked`); filtered listing; JSON/CSV export; every operator action and gateway/approval event carries the real actor. |
| Alerts | None. | `alerts.py`: `threat_blocked` and `repeated_blocks` alerts with dedupe in a window, listing/filtering, acknowledgement (approver only), audit and WebSocket broadcasts. |
| HTTP hardening | FastAPI defaults + wildcard CORS; default error responses. | Pure ASGI middleware: CSP and security headers on every response, no-store caching, request-ID echo/regeneration, 1 MB body pre-buffer cap (`413`), sliding-window rate limits (`login`, `chat`, `gateway`, `writes`, `llm`, `default` -> `429` + `Retry-After`), sanitized `422`/`500` responses, structured request logging. |
| Config and secrets | Scattered `os.getenv` calls; dev defaults everywhere. | Central `config.py` with bounds; `AGENTGUARD_SECRET` required in production; startup validation; auto-seed off by default in production; runtime provider keys Fernet-encrypted at rest; keys hashed; no raw keys listed after issuance. |
| Provider resilience | Basic request wrappers. | Timeouts, bounded retries, circuit breaker with cooldown, model catalogue, masked runtime config, connection test, safe fallback to the deterministic planner on any provider failure, proposal validation for policy assist. |
| System operations | Status + kill switch. | Adds `/health/live`, `/health/ready` (`503` on failure), `/system/metrics` (decision totals, per-hour buckets, risk distribution, top tools/threats, open alerts), `/system/settings` (read/update runtime limits, audited), runtime LLM config and circuit states. |
| Frontend | Single `index.html`/`style.css`/`app.js`, basic Mission Control; inline handlers/styles. | Complete dependency-free ES-module SPA: login, dashboard, agents + detail, policies + simulator, sandbox, approvals, activity + action-detail modal, threats/alerts, audit + verify/export, customer portal, settings. Strict-CSP compatible (no inline handlers/styles), hash routing, SVG charts, 19 real browser screenshots. |
| SDK | 54-line agent client. | `AgentGuard` (execute, get action, wait for approval, health) and `AgentGuardConsole` (login/logout, agents, policies, approvals, audit, alerts) with typed `AgentGuardError`. |
| Tests | 32 test functions in 4 files. | 179 collected tests across 10 files, isolated temp SQLite per test, mocked provider HTTP, covering auth/RBAC, default-deny, threat rules, approvals, audit, customer portal, LLM/provider logic, WebSocket/alerts/system, HTTP hardening and security helpers. |
| Packaging | Initial Dockerfile/compose/run script. | Non-root multi-step image healthcheck on `/health/live`, compose with required secret, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, named volume, loopback-only port, `.dockerignore`, full `.env.example`, POSIX launcher. |
| Documentation | One README. | Root README plus `ARCHITECTURE.md`, `SECURITY.md`, `API.md`, `TESTING.md`, `DEVELOPMENT.md`, this document, preserved original README and screenshots. |

## 4. Detailed enhancements and where to find them

### 4.1 Identity, sessions and RBAC

**Original:** `backend/auth.py` only implemented `authenticate_agent`. Every management endpoint (`/agents*`, `/policies*`, `/approvals*`, `/audit-events*`, `/system/*`, `/company/*`, `/actions*`, `/customers/*`, `/chat/*`, `/llm/*`, `/security/*`, `/demo/*`) was unauthenticated. `ApprovalDecision` accepted `approved_by` from the caller.

**Now:**

- `backend/auth.py` - agent Bearer key authentication (hash lookup, revoked/expiry/disabled/agent-status checks), operator key authentication, login session creation/revocation, `get_current_user` (Bearer precedence), `require_admin`, `require_approver`, `require_reader`, customer token verification.
- `backend/routers/auth.py` - `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`.
- `backend/security.py` - `ag_operator_` / `ag_` key generation, SHA-256 hashing, prefixes/masks, Fernet key derivation, signed customer tokens.
- `backend/routers/*.py` - role dependencies on every route; see the role matrix in [`API.md`](API.md#1-authentication) and [`SECURITY.md`](SECURITY.md).
- Credential lifecycle: `POST /agents/{id}/credentials`, `POST /agents/{id}/credentials/{cred_id}/revoke`, per-agent credential limits, optional expiry, metadata-only listings.

**Evidence:** `git show f15b4b7:backend/auth.py` (31 lines) vs `backend/auth.py`; `git show f15b4b7:backend/main.py` route handlers with no `Depends` guards; `backend/tests/test_auth_rbac.py` (28 tests).

### 4.2 Default-deny policy engine and tool registry

**Original:** the original policy engine was fail-closed on missing permission but **fail-open on policy**: if an agent had the permission and no policy matched, it returned `ALLOW` ("no policy restricts this request"). Tool names were free-form strings; argument validation was absent and malformed arguments could raise uncaught errors or IndexError/KeyError in `tool_executor`.

**Now:**

- `backend/tool_registry.py` - 21 `ToolSpec` entries with `resource_action`, classification, destructive/mutating/bulk flags, category, risk base and typed `ArgSpec` arguments. `validate_arguments` returns cleaned values and error strings; unknown tools are rejected.
- `backend/policy_engine.py` - explicit ALLOW required; DENY precedence; permission check; kill switch and agent status checks; extended operators/text conditions; full evaluation snapshots for explainability. `condition_matches` handles numeric coercion and absent arguments safely.
- `backend/gateway.py` - validation happens before policy; invalid arguments produce a persisted `DENY` decision (`BLOCKED`) with validation errors in explainability, never a tool execution.

**Evidence:** `git show f15b4b7:backend/policy_engine.py` (final fallback returns ALLOW) vs `backend/policy_engine.py::evaluate`; `backend/tests/test_gateway_decisions.py` (default-deny and precedence tests); `backend/tests/test_threat_detection.py` (argument rules).

### 4.3 Deterministic threat detection and explainable risk

**Original:** `featherless_security_analysis` was an LLM call used for `/security/analyze-prompt` and `/actions/{id}/analyze`; there was no deterministic detector in the gateway pipeline. Risk scoring was a compact heuristic without a detailed factor model or escalation rule.

**Now:**

- `backend/threat_detection.py` (new) - deterministic instruction and argument rules with codes, categories, scores, severity and hard-block flags. Covers override/system/role-play/secret-extraction/delimiter/exfiltration/destructive instructions, bypass/coercion, zero-width and encoded payloads, SQL injection, path traversal, command injection, null bytes, amount anomalies/high amounts, bulk limits, sensitive data (Luhn-checked cards, etc.), oversized arguments and cross-customer IDOR. Hard blocks force `DENY` even when an ALLOW policy exists, raise alerts and leave company data untouched.
- `backend/risk_engine.py` - explainable factors (operation sensitivity, data classification, transaction amount, environment, agent risk, behaviour/velocity) summed to 0-100, mapped to `LOW`/`MEDIUM`/`HIGH`/`CRITICAL`, with `to_dict()` for the API.
- `backend/gateway.py` - `_explainability()` assembles validation, threat, policy, risk, overlays and behaviour; persisted with the action. Mutating `ALLOW` decisions at/above the runtime escalation threshold become `REQUIRE_APPROVAL`; non-mutating actions are not escalated by risk alone.
- `backend/llm_providers.py` - `deterministic_security_analysis` computes the verdict first; provider output only adds narrative and failures add `llm_error` without changing the verdict.

**Evidence:** `backend/threat_detection.py`, `backend/risk_engine.py`, `test_threat_detection.py` (38 tests), `test_gateway_decisions.py`, `test_llm_and_ai.py`. Policy simulation (`POST /policies/simulate`) now returns the same validation/threat/risk/evaluation pipeline without writing records.

### 4.4 Approval workflow hardening

**Original:** `approve_action` read the approval, checked `status == "PENDING"`, re-checked only kill switch/agent status, then set APPROVED and executed. The approver string was caller-supplied (`body.approved_by`). There was no expiry handling, no atomic claim, no full policy/threat re-authorization, no queue limit, and errors were `400` with raw `ValueError` text. Duplicate pending detection existed in a basic form.

**Now:**

- `backend/gateway.py::decide_approval` / approve pre-check, `ApprovalConflict` (409), `ApprovalExpired` (410), `ApprovalReauthorizationError` (403), `ApprovalNotFound` (404).
- Lazy expiry (`expire_stale_approvals`) based on `APPROVAL_TTL_HOURS`; `GET /approvals` triggers expiry before listing.
- Atomic claim: only one decide call can transition a `PENDING` approval; a conditional update prevents double execution under concurrent submission (double-submit returns `409`).
- Full re-authorization before execution: kill switch, agent status/permissions, fresh policy evaluation, argument validation and hard-threat checks. Failure marks the approval `DENIED` (`approved_by: "system:reauthorization"`), records `approval_auto_denied`, executes nothing and returns `403`.
- Executed result is returned and stored; execution failure is recorded safely; the deciding operator's real identity is recorded in `approvals.py` and the audit event.
- Queue limits: `MAX_PENDING_APPROVALS_PER_AGENT` (runtime-overridable) denies new approval-bound requests beyond the cap; identical pending requests return the existing approval with `duplicate: true`.

**Evidence:** `git show f15b4b7:backend/gateway.py` approve/deny functions vs `backend/gateway.py` and `backend/routers/approvals.py`; `backend/tests/test_approvals.py` (15 tests).

### 4.5 Customer portal scoping (IDOR fix)

**Original:** `/chat/message` took `customer_id` in the body with no authentication, and `/chat/customer-profile/{customer_id}` returned any customer's full profile with no authentication. `/company/*` and `/customers/{id}` were also open.

**Now:**

- `POST /chat/session` validates the customer and issues an HMAC-SHA256 signed `customer_id|expiry` token (TTL `CUSTOMER_TOKEN_TTL_HOURS`, default 12h).
- `POST /chat/message` and `GET /chat/customer-profile/{id}` require the token via `X-Customer-Token` header or `customer_token` body; mismatch between token subject and requested/body customer returns `403`; expired/tampered tokens return `401`.
- Customer chat executes through the same gateway as `CustomerSupportAgent`; injected export attempts are blocked by deterministic rules, large refunds land in approvals without touching the wallet.
- `/customers/export` is a public `404` stub in place of the original unauthenticated export endpoint; `/customers/{id}` and `/company/*` require an operator read role; `/company/reset` is admin-only and audited.
- Company table names are allowlisted; unknown names return `400`.

**Evidence:** `backend/routers/chat.py`, `backend/routers/company.py`, `backend/security.py` token helpers, `test_customer_chat.py` (15 tests).

### 4.6 Audit chain hardening and export

**Original:** `audit.py` (38 lines) had a hash chain and a basic verify. Appends were not serialized; there was no unique constraint/retry, no export, and no detailed broken-position reporting.

**Now:** `backend/audit.py` uses an `RLock` and retry on unique-index conflicts (see `models.py`/`database.py` for the index), explicit UTC timestamps, canonical content hashing, `ChainStatus` with broken event/seq/head, and an `_FIELDS` allowlist to reject typos. `backend/routers/audit.py` adds filters, CSV/JSON export and detailed verify responses. Every login, logout, agent mutation, credential issue/revoke, policy change, approval decision, auto-deny, alert acknowledgement, kill-switch change, settings update, LLM config update and company reset records the acting operator's user id.

**Evidence:** `git show f15b4b7:backend/audit.py` vs `backend/audit.py`, `backend/routers/audit.py`; `test_audit.py` (8 tests).

### 4.7 HTTP and middleware hardening

**Original:** no custom middleware, wildcard CORS with credentials, no request size cap, no rate limits, default FastAPI validation/error bodies.

**Now:** `backend/middleware.py` is a pure ASGI middleware stack:

- Security headers and a strict CSP (`default-src 'self'`, `script-src 'self'`, `style-src 'self'`, no `unsafe-inline`) on full responses, including middleware-generated `413`/`429`/`500`; CSP is skipped only on documentation paths (`_DOCS_PATHS`).
- `Cache-Control: no-store` for API/static responses as configured; `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy` and related headers.
- Request IDs: safe client-supplied `X-Request-ID` echoed, otherwise generated; attached to responses and error bodies.
- Body cap: pre-buffers bounded chunks up to `MAX_BODY_BYTES` (default 1,000,000; clamped 1 KiB-20 MB), returning `413` for declared or chunked oversize bodies before the app parses JSON.
- Sliding-window in-memory rate limiting per bucket (`login`, `chat`, `gateway`, `writes`, `llm`, `default`) with `429` and `Retry-After`.
- Sanitized `422` (at most 10 errors, truncated messages) and generic `500` JSON; unhandled exceptions are logged with the request id, never returned.
- Structured request logging in `backend/logging_config.py`.

**Evidence:** `backend/middleware.py`, `backend/main.py`, `test_http_hardening.py` (9 tests), `test_security_helpers.py`.

### 4.8 Alerting, observability and runtime settings

**Original:** no alerts; `/system/status` counters and a kill switch endpoint only.

**Now:** `backend/alerts.py` creates and dedupes `threat_blocked` and `repeated_blocks` alerts, broadcasts them over WebSocket and writes an audit event. `backend/routers/alerts.py` lists/filters and acknowledges (approver only, `409` on repeat). `backend/routers/system.py` adds liveness/readiness, status (including audit-chain status and counts derived from real rows), metrics, kill switch (admin, audited), `/tools`, and admin-only runtime settings (`approval_ttl_hours`, `risk_escalation_threshold`, `max_pending_approvals_per_agent`, validated and audited). See `backend/tests/test_ws_alerts_system.py` (11 tests).

### 4.9 LLM provider abstraction and resilience

**Original:** straightforward Featherless/Anthropic call helpers; `/llm/config` stored runtime values in `SystemSetting`; no circuit breaker, timeout/retry policy, masked config response, or provider validation on proposals.

**Now:** `backend/llm_providers.py` adds runtime/encrypted key management, per-provider availability and model catalogue, test-connection endpoint, request timeouts and bounded retries, a per-provider circuit breaker with cooldown, structured `LLMError`, JSON parsing/validation, deterministic fallback in the planner, validated policy proposals, and deterministic-first security analysis. `backend/routers/ai.py` exposes `/llm/models`, `/llm/config`, `/llm/test`, `/agent/run`, `/security/analyze-prompt` and `/demo/run/{scenario}`. All provider paths were tested with mocked HTTP only - no live keys were available (see `TESTING.md`).

### 4.10 Console rewrite

**Original:** `frontend/index.html` (463 lines), `style.css` (817 lines), `app.js` (810 lines) - customer chat plus a single Mission Control page, with inline handlers/styles.

**Now:** `frontend/` has a 20-line shell loading `/static/css/app.css` and ES modules. `js/views/` contains 13 view modules covering 12 hash routes plus the action-detail modal. All data comes from the real API; no inline script/style violates the CSP. `docs/assets/screenshots/` holds 19 screenshots captured in Chrome against the real backend during verification. The original files are removed intentionally; their design intent (customer chat + operator control) is preserved and expanded.

### 4.11 Tests

The four original test files were replaced, not deleted without trace: their content is in git history at `f15b4b7`. Coverage grew from 32 test functions to 179 collected tests across 10 modules:

| Original file (f15b4b7) | Tests | Replaced by |
|---|---:|---|
| `test_company_db_and_chatbot.py` | 6 | `test_customer_chat.py` (expanded customer/company flows) |
| `test_featherless_integration.py` | 8 | `test_llm_and_ai.py` (mocked providers, circuit breaker, planner, policy assist, SDK) |
| `test_gateway_pipeline.py` | 15 | `test_gateway_decisions.py`, `test_approvals.py`, `test_threat_detection.py` (integration) |
| `test_security.py` | 3 | `test_auth_rbac.py`, `test_security_helpers.py`, `test_http_hardening.py`, plus threat/customer/audit security tests |

Full results: 179 passed, 4 deprecation warnings, 116.94s on Windows (Python 3.11.9). See [`TESTING.md`](TESTING.md) for per-file coverage and the explicit list of what was not verified (Docker runtime, live LLM providers, scale/performance, external pen-test/dependency audit).

## 5. What was deliberately preserved

- The gateway-only execution boundary: `tool_executor.execute_tool` remains the only mapping from tool names to protected services and is called only by the gateway after a final ALLOW (or after approval re-check).
- Deterministic, model-independent enforcement: no LLM call can decide ALLOW/DENY/APPROVAL. LLMs are used for planning suggestions, policy drafting (proposals only) and narrative analysis - all validated or advisory.
- The protected service adapters and company database format, including the seeded NovaCommerce data and demo scenario endpoints (`1-normal-read`, `2-small-refund`, `3-large-refund`, `4-prompt-injection`, `5-production-deploy`; see `/demo/run/{scenario}` and `backend/demo.py`).
- Existing customer-facing flows (chat session, message, profile) and operator flows (Mission Control -> dashboard, approvals, simulator, tools, kill switch), now authenticated.
- Original README preserved at `docs/ORIGINAL_HACKATHON_README.md`.

## 6. Honest boundaries of this pass

- **No new product domains.** This pass hardened and expanded the existing hackathon product; it did not add user self-service, multi-tenancy, external IdP/SSO, or a separate policy language/UI builder.
- **Docker runtime was not executed.** The daemon was unavailable. `docker compose config --quiet` passed with a placeholder secret; the Dockerfile/compose were not built or started here.
- **Live LLM providers were not exercised.** Keys were unavailable; provider code was validated with mocks and the default offline planner.
- **Scale/performance and external audit are out of scope of the test run.** SQLite and the in-memory rate limiter are single-node designs; no load tests, penetration test or dependency vulnerability scan were run.
- **One role per operator.** There is no operator-management UI; operators are seeded via `seed.py`.
- **No license file** was included in the original repository and none was invented here.

## 7. How to verify the separation yourself

```bash
# Original file list and README
git ls-tree -r --name-only f15b4b7
git show f15b4b7:README.md

# Original auth (agent-only), policy fallback and approval body
git show f15b4b7:backend/auth.py
git show f15b4b7:backend/policy_engine.py
git show f15b4b7:backend/schemas.py

# Everything added/changed by the hardening pass
git diff --stat f15b4b7..main

# Current tests
.venv/bin/python -m pytest -q backend/tests      # Windows: .venv\Scripts\python.exe
```
