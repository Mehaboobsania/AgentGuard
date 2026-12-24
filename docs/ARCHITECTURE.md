# Architecture

This document describes how AgentGuard is put together: the components, the request flows, the decision pipeline, the persisted data model, and the places where it is designed to be extended. Security properties are covered in depth in [`SECURITY.md`](SECURITY.md).

## 1. Design goals

1. **One enforcement choke point.** Nothing reaches a protected tool except through `backend/gateway.py`. Routes, the customer chatbot, the demo scenarios and the Threat Lab all call the same `gateway.process_action()`.
2. **Deterministic authorization.** ALLOW / DENY / REQUIRE_APPROVAL, threat findings and risk scores are computed by pure Python rules. LLM providers are optional assistants and their output is never an enforcement signal.
3. **Fail closed.** Missing permission, missing explicit ALLOW, unknown tool, invalid arguments, inactive agent or an engaged kill switch all produce `DENY`. Unexpected tool execution failures fail closed as well.
4. **Explainability by default.** Every gateway response and every stored action carries a stage-by-stage `explainability` object (validation, threat report, policy evaluations, risk factors, overlays).
5. **Auditability.** Decisions, approvals, alerts, kill-switch/setting changes and operator logins are appended to a SHA-256 hash chain.
6. **Separation of planes.** Agents authenticate with their own keys; console operators authenticate with operator keys and role-based sessions. A customer portal token is scoped to one customer and cannot act as an operator or an agent.

## 2. System context

```text
+--------------+     Bearer ag_...      +-------------------------------------------+
| AI agent /   | ---------------------> |                                           |
| SDK client   | <--------------------- |                                           |
+--------------+   decision + explain   |              AgentGuard                   |
                                         |                                           |
+--------------+   ag_session cookie    |  SecurityMiddleware (pure ASGI)           |
| Console SPA  | <====================> |    headers/CSP, request id, body cap,     |
| (browser)    |   REST + WebSocket     |    rate limits, sanitized errors, logs    |
+--------------+                        |                                           |
                                         |  Auth/RBAC  ->  Gateway pipeline          |
+--------------+  X-Customer-Token      |                  |                        |
| Customer     | ---------------------> |                  v                        |
| chat client  | <--------------------- |           tool_executor.py                |
+--------------+   reply + workflow      +------------------|------------------------+
                                                             | (only after ALLOW or
                                                             v  approved + re-checked)
                                          +--------------------------------------+
                                          | Protected company services           |
                                          |  mock_services/*  -> NovaCommerce    |
                                          |  SQLite (customers, orders, invoices,|
                                          |  transactions, support tickets)       |
                                          +--------------------------------------+
```

Supporting stores and services:

- **Control-plane SQLite DB** (`DATABASE_URL`): users, sessions, agents, credentials, policies, action requests, policy evaluations, risk assessments, approvals, audit chain, tools, alerts, system settings.
- **Company SQLite DB** (`COMPANY_DATABASE_URL`): the protected NovaCommerce data, reached only through `company_database.py` / `mock_services/*`, which are imported only by `tool_executor.py`, `routers/company.py` and `routers/chat.py` (profile rendering after validation).
- **LLM providers** (optional, outbound HTTPS): Featherless.ai (OpenAI-compatible chat completions) and Anthropic. Used by `ai_agent.py` for tool planning and conversational wording, and by `routers/policies.py` / `routers/ai.py` for policy drafting and narrative threat analysis.

## 3. Backend module map

| Module | Responsibility |
|---|---|
| `main.py` | App factory, lifespan (config validation, DB init, runtime LLM config load, optional auto-seed), router registration, validation error handler, static SPA serving, favicon |
| `config.py` | Environment-driven `Settings` singleton, `.env` loading, bounds and production validation |
| `logging_config.py` | Logging setup, request-ID context variable, access log formatting |
| `middleware.py` | `SecurityMiddleware` (pure ASGI): request IDs, hardened headers/CSP, body-size cap with pre-buffering, sliding-window rate limiter, sanitized 413/429/500 responses, access logs |
| `security.py` | Key generation, SHA-256 hashing, key masking, Fernet encryption/decryption derived from `AGENTGUARD_SECRET`, signed customer tokens |
| `database.py` | SQLAlchemy engine/session factory, SQLite pragmas (WAL, foreign keys, busy timeout), `init_db()` |
| `models.py` | ORM models and helpers (action/approval JSON accessors, audit hash computation) |
| `schemas.py` | Pydantic request bodies and validation bounds |
| `auth.py` | Agent credential authentication, operator key/session authentication, `require_admin` / `require_approver` / `require_reader`, session cookie helpers, login audit |
| `tool_registry.py` | Registry of the 21 protected tools: permission mapping, argument specs and validation, risk metadata (`risk_base`, classification, destructive/mutating/bulk flags) |
| `threat_detection.py` | Deterministic detectors for prompt injection, override/obfuscation, exfiltration, destructive intent, credential access, encoded payloads, tool misuse and IDOR-style argument mismatches |
| `risk_engine.py` | Deterministic additive risk scoring with named factors and bands (LOW < 30 <= MEDIUM < 60 <= HIGH < 80 <= CRITICAL) |
| `policy_engine.py` | Policy evaluation: kill switches, agent status, permissions, condition matching, DENY > REQUIRE_APPROVAL > ALLOW > default DENY |
| `gateway.py` | `process_action`, overlays, persistence, alerts, events, `approve_action`, `deny_action`, expiry, re-authorization, runtime settings accessors |
| `tool_executor.py` | Tool -> protected service dispatch and safe error mapping |
| `company_database.py` | Protected NovaCommerce schema, seed data, queries and reset |
| `mock_services/*` | Thin adapters over the protected domain (customer db, payments, git, communication) |
| `audit.py` | Hash-chained audit append (serialized with a lock), verification, explanations |
| `alerts.py` | Alert creation with optional dedupe, severity normalisation, burst detection |
| `ws_manager.py` | WebSocket connection registry, thread-safe broadcast into the asyncio loop |
| `llm_providers.py` | Provider config resolution (runtime DB values override env), Fernet-encrypted runtime keys, HTTP client with timeouts/retries, circuit breakers, Featherless/Anthropic helpers, curated model catalog |
| `ai_agent.py` | Tool planning (provider or deterministic fallback), plan sanitisation, customer-facing reply generation, `run_customer_support_agent` |
| `demo.py` | Five scripted scenarios executed against the real gateway |
| `seed.py` | Idempotent seeding of operators, agents, credentials, policies, tools and default settings; key file management |
| `sdk/agentguard_sdk.py` | `AgentGuard` and `AgentGuardConsole` HTTP clients |
| `routers/*.py` | HTTP/WebSocket surface, grouped by domain (see `API.md`) |

## 4. Gateway pipeline

`gateway.process_action(db, agent, tool, arguments, context, user_id, source)` is the single decision path.

### 4.1 Idempotent pending-approval reuse

Before creating a new request, the gateway looks for an existing `WAITING_APPROVAL` action from the same agent with the same tool and canonically identical arguments that still has a `PENDING`, unexpired approval. If found, it returns that request with `duplicate: true` and stores nothing new. Expired approvals encountered here are expired and skipped.

### 4.2 Stages

1. **Request record.** A `request_id` (`req_...`) is generated and an `ActionRequest` row is created with status `RECEIVED` so every attempt is traceable. An `action_received` event is broadcast.
2. **Tool validation.** `tool_registry.get_spec(tool)` must exist, and `validate_arguments` must accept the arguments: required fields, types (numeric strings normalised), integer/float min/max, string max length, enum membership, unknown arguments rejected. Validation failures are recorded and force `DENY` at overlay time; they are still evaluated through the rest of the pipeline so the record shows what policy *would* have said.
3. **Threat detection.** `threat_detection.analyze(tool, arguments, instruction_texts, subject_customer_id)` inspects the free-text context (`reason`, `instruction`, `prompt`, `message`, `notes`), nested string arguments for encoded payloads and injection markers, and tool arguments for misuse (for example a customer-scoped request naming a different customer id). The result is a `ThreatReport` with findings (`code`, `category`, `severity`, `hard_block`, `message`, `matched`), score and level.
4. **Policy evaluation.** `policy_engine.evaluate(db, agent, tool, effective_args, kill_switch)` runs in this order:
   - global kill switch -> `DENY`
   - agent status must be `ACTIVE` -> otherwise `DENY`
   - per-agent kill switch -> `DENY`
   - unknown tool -> `DENY`
   - agent must hold the tool's permission (`resource.action`) -> otherwise `DENY`
   - load enabled policies for this tool (agent-specific + global), match conditions (operators: `always`, `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`)
   - any matching `DENY` -> `DENY` (wins regardless of priority)
   - any matching `REQUIRE_APPROVAL` -> `REQUIRE_APPROVAL`
   - any matching `ALLOW` -> `ALLOW`
   - otherwise -> `DENY` (default deny)

   Conditions are evaluated against cleaned/normalised arguments when validation passed, so `"6000"` and `6000` are treated identically. A policy evaluation record is produced for every matched policy.
5. **Risk scoring.** `risk_engine.assess_risk(tool, effective_args, agent, threat_report, behavior)` starts from the tool's base weight and adds documented factors: data classification, destructive flag, financial amount bands, production environment, bulk operations, outbound communication, agent risk profile, permission footprint, threat findings, recent blocked requests and request velocity. It returns a score clamped to 0-100, a level, and the list of contributing factors. Behaviour statistics come from `_behavior_stats` (recent actions and blocks for the agent).
6. **Overlays (final decision).** In order:
   - validation failure -> `DENY` (`validation_block`)
   - hard-block threat finding -> `DENY` (`threat_block`), regardless of what policy said
   - policy `ALLOW` + mutating tool + threat level `HIGH`/`CRITICAL` -> `REQUIRE_APPROVAL` (`threat_escalation`)
   - policy `ALLOW` + mutating tool + `risk_score >= risk_escalation_threshold` (default 80, runtime-adjustable) -> `REQUIRE_APPROVAL` (`risk_escalation`)

   Overlays can only tighten the policy result, never relax it. A policy `DENY` cannot be upgraded.
7. **Persistence.** A `final` stage is appended to `explainability`; matched policy evaluations and the risk assessment are stored; the `ActionRequest` is updated with the final tool, normalised arguments, scores, levels, reason, explainability JSON and duration.
8. **Outcome handling.**
   - `DENY`: mark `BLOCKED`, append an `action_blocked` audit event, broadcast, raise alerts (threat alerts for high/critical findings and a repeated-blocks burst check), return.
   - `REQUIRE_APPROVAL`: enforce `max_pending_approvals_per_agent` (queue limit -> deny), mark `WAITING_APPROVAL`, create an `ApprovalRequest` with TTL, append `approval_requested`, broadcast `approval_required`, return the `approval_id`. The company database is not touched.
   - `ALLOW`: call `_execute_and_finalize`.

### 4.3 Execution and finalisation

`_execute_and_finalize` runs `tool_executor.execute_tool(tool, arguments)`, measures duration, persists the result, appends an `action_executed` or `execution_error` audit event and broadcasts the event. Tool execution errors are mapped to a safe message (no stack traces or internal details) and recorded as `DENY` / `FAILED`. Successful execution returns `decision: "ALLOW"`, `status: "EXECUTED"`, the tool result, and the full explainability block.

### 4.4 Response shape

| Field | Meaning |
|---|---|
| `request_id`, `action_request_id`, `approval_id` | Correlation identifiers (`approval_id` is `null` unless approval is involved) |
| `decision` | `ALLOW` \| `DENY` \| `REQUIRE_APPROVAL` |
| `status` | `EXECUTED` \| `FAILED` \| `BLOCKED` \| `PENDING_APPROVAL` |
| `risk_score`, `risk_level`, `threat_score`, `threat_level` | Deterministic scores and bands |
| `reason` | Human-readable explanation of the final decision |
| `result` | Tool output for executed actions, otherwise `null` |
| `duplicate` | `true` only when an existing pending approval was returned |
| `explainability` | `stages`, `validation`, `threat`, `policy`, `risk`, `overlays`, `behavior` |

## 5. Human approval lifecycle

```text
gateway REQUIRE_APPROVAL
        |
        v
ApprovalRequest(PENDING, expires_at = now + approval_ttl_hours)
        |
   +----+-----------------------------+
   |                                  |
   v                                  v
POST /approvals/{id}/approve      POST /approvals/{id}/deny
   |                                  |
   | 1. atomic claim PENDING->APPROVING | 1. atomic claim PENDING->DENIED
   | 2. re-authorize:                  | 2. action -> DENY / DENIED
   |    - action + agent still exist    | 3. audit approval_denied
   |    - kill switch off                | 4. broadcast approval_denied
   |    - agent active, status/perm ok   |
   |    - policy no longer DENY          |
   |    - no hard-block threat finding   |
   | 3. mark APPROVED (consumed_at set) |
   | 4. audit approval_granted          |
   | 5. execute via _execute_and_finalize|
```

Key properties:

- **Role-gated:** only `admin` and `approver` may decide. The deciding operator's name and user id are recorded in the approval and the audit event.
- **Atomic anti-replay:** the `PENDING -> APPROVING` (approve) or `PENDING -> DENIED` (deny) transition is a conditional `UPDATE ... WHERE status = 'PENDING'`; only one caller can win. Any later decision attempt gets `409 Conflict`. A replayed approval never executes the tool twice.
- **Expiry:** approvals past `expires_at` are expired lazily when inspected or decided (`410 Gone` semantics via `ApprovalExpired`).
- **Re-authorization:** approval does not bypass the gateway. If the kill switch was enabled, the agent was disabled, the permission was removed, the policy changed to deny, or a threat hard block now applies, the approval is auto-denied (`approval_auto_denied`) and the action remains unexecuted.
- **Approval queue limit:** a per-agent pending-approval cap stops approval-queue flooding; excess requests are denied.

## 6. Customer chat flow

```text
POST /chat/session {customer_id}
   -> verifies customer exists, issues HMAC-signed token "customer_id|expiry"

POST /chat/message  (X-Customer-Token header or body customer_token)
   -> validates token signature + expiry
   -> body customer_id, if present, must equal the token's customer (else 403)
   -> ai_agent.run_customer_support_agent(...)
        1. plan tool call (Featherless -> Anthropic -> deterministic regex planner)
        2. sanitize plan (tool must be registered; argument bounds; default customer)
        3. gateway.process_action(agent=CustomerSupportAgent, ...)
        4. reply text (provider if available, otherwise deterministic template)
   -> returns reply + workflow {customer, ai_agent, agentguard, company_database}
```

The customer portal never executes tools directly. Even if a model or the deterministic planner emits `export_customers` or a large refund, the request passes through the gateway with the `CustomerSupportAgent` identity. The token is bound to a single customer id, and the gateway's threat detector flags requests whose instructions or arguments target a different customer or system data.

`GET /chat/customer-profile/{customer_id}` accepts either an operator session/Bearer key or a customer token for that same customer (401 without/invalid token, 403 for a different customer, 404 for unknown customers). The legacy unauthenticated `POST /customers/export` and `GET /customers/{id}` routes are now a 404 stub and an operator-only endpoint respectively.

## 7. Identity and sessions

- **Agents:** `Authorization: Bearer ag_...`. Only the SHA-256 hash is stored in `AgentCredential.key_hash`. The credential must be unrevoked and its agent must be active. A body `agent_id` is optional and must match the credential's agent, otherwise `403`. A key maps to exactly one agent.
- **Operators:** `POST /auth/login` with `api_key` verifies the operator key hash, creates an `AdminSession` row (hashed session token, expiry, request metadata), sets the `ag_session` cookie (`HttpOnly`, `SameSite=Lax`, `Secure` in production) and appends a `login_success` audit event. Logout revokes the session row and clears the cookie.
- **Operator API clients:** `Authorization: Bearer <operator key>` is accepted on operator endpoints (including the SDK). When both a Bearer header and a cookie are present, a valid Bearer header takes precedence; an invalid Bearer header is rejected rather than silently falling back to the cookie.
- **Role dependencies:** `require_reader` (admin, approver, auditor), `require_approver` (admin, approver), `require_admin` (admin). The full matrix is in `SECURITY.md`.

## 8. Data model (control plane)

| Table / model | Purpose |
|---|---|
| `User` | Console operator: name, role, API key hash, active flag |
| `AdminSession` | Server-side session: hashed token, user, expiry, IP, user agent, revoked flag |
| `Agent` | Registered agent: name, description, permissions list, status (`ACTIVE`/`DISABLED`), risk level, kill switch, timestamps |
| `AgentCredential` | Hashed agent API key, label, revocation state, last-used time |
| `Policy` | Name, description, optional `agent_id` (global when null), tool, effect, condition field/operator/value, priority, enabled |
| `ActionRequest` | One gateway attempt: request id, agent, user id, tool, canonical arguments/context JSON, decision, status, risk/threat scores, reason, explainability JSON, result/error, duration |
| `PolicyEvaluation` | Matched policy for an action (policy id/name, effect, explanation) |
| `RiskAssessment` | Risk score/level, threat score/level, factors JSON for an action |
| `ApprovalRequest` | Pending/historic approval: action reference, requesting agent/user, tool, arguments, reason, risk, status, expiry, deciding operator, note/reason, consumed timestamp |
| `AuditEvent` | Append-only hash-chained event: sequence, previous hash, payload fields, current hash, timestamp |
| `Tool` | Synchronised registry catalogue rows (description, classification, destructive/mutating/bulk flags, category, risk base, argument schema JSON) |
| `SecurityAlert` | Alert type, severity, title, description, agent/request/tool references, status (`OPEN`/`ACKNOWLEDGED`), acknowledged-by/at, metadata |
| `SystemSetting` | Key/value runtime settings (kill switch, encrypted provider keys, runtime limits) |

The protected company database has five tables: `company_customers`, `company_orders`, `company_invoices`, `company_transactions`, `company_support_tickets`. It uses SQLite with WAL mode and foreign keys, and is re-seeded on first init or via `POST /company/reset` (admin only, audited).

## 9. Audit chain

`audit.record_event` serialises appends with a process-wide lock, reads the last event's hash (`GENESIS` for the first), builds an `AuditEvent` with explicit defaults for every hashed field and `created_at`, computes `current_event_hash = SHA-256(canonical JSON of the hashed fields including previous_event_hash)`, and commits. `audit.verify_chain` walks events by ascending sequence and checks both the previous-hash link and the recomputed hash for each event. `GET /audit-events/verify` reports `verified`, count and a message; `GET /audit-events/export` downloads filtered events as JSON or CSV (any authenticated operator role).

Event types include `login_success`, `login_failed`, `logout`, `agent_created`, `credential_created`, `credential_revoked`, `agent_status_changed`, `agent_updated`, `agent_kill_switch`, `policy_created`, `policy_updated`, `policy_deleted`, `action_blocked`, `action_executed`, `execution_error`, `approval_requested`, `approval_granted`, `approval_denied`, `approval_expired`, `approval_auto_denied`, `security_alert`, `alert_acknowledged`, `kill_switch_changed`, `settings_updated`, `llm_config_updated`, `company_database_reset`, `customer_chat_action`.

The chain is tamper-evident with respect to row modification/deletion/reordering. It is not a substitute for external anchoring: a party with full write access to the database could recompute a whole chain. Exporting or shipping the chain head to an append-only external store is recommended for high-assurance deployments.

## 10. HTTP hardening middleware

`SecurityMiddleware` is a pure ASGI middleware registered outermost (wrapped only by CORS when configured). For every HTTP request it:

1. assigns or validates `X-Request-ID` (bounded, safe charset; regenerated otherwise) and stores it in a context variable for logs and error bodies;
2. enforces the body limit: declared `Content-Length` over `MAX_BODY_BYTES` is rejected immediately; otherwise bodies for methods that can carry content (`POST`, `PUT`, `PATCH`, `DELETE`, or requests with a declared length/transfer encoding) are pre-buffered up to the limit before the application sees them, and oversized bodies get `413` before FastAPI parses them. The buffered body is replayed to the app; an early `http.disconnect` is preserved. Bodies within the limit pass through unchanged;
3. applies sliding-window rate limits per bucket (`login`, `chat`, `gateway`, `llm`, `writes`, `default`); on rejection returns `429` with `Retry-After`;
4. adds hardened headers to every response: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Cache-Control: no-store` for non-static responses, and a strict `Content-Security-Policy` for HTML/API responses. CSP is omitted only for the docs paths (`/docs`, `/redoc`, `/openapi.json`, `/docs/oauth2-redirect`) so Swagger UI can load its assets;
5. converts unhandled exceptions into a sanitized `500` JSON body and writes a structured access log line (method, path, status, duration, request id, client).

Error responses generated by the middleware itself (413, 429, 500) go through the same header function, so they carry the same security headers and request id as application responses.

## 11. LLM provider abstraction

`llm_providers.py` centralises everything model-related:

- **Configuration precedence:** runtime values stored in `SystemSetting` (set by admins through `POST /llm/config`; API keys Fernet-encrypted) override environment variables.
- **Provider selection:** `LLM_PROVIDER=auto` tries Featherless, then Anthropic, then the deterministic planner; explicit `featherless` / `anthropic` restrict the attempt order; `deterministic` or `off` forces offline planning. A provider is "available" only when its API key is configured.
- **Resilience:** `_http_request` implements connect/read timeouts, bounded retries with backoff for transient failures, and a per-provider circuit breaker (`LLM_FAILURE_THRESHOLD` consecutive failures open the circuit for `LLM_COOLDOWN_SECONDS`). Malformed JSON or missing expected fields count as failures and raise `LLMError`.
- **Response validation:** plan proposals are sanitised by `ai_agent._sanitize_plan` (tool must be registered, arguments clipped to schema limits); policy proposals are validated against the tool registry, operators, effects and condition fields, and are returned as drafts only, never saved.
- **Narrative analysis:** `analyze-prompt`, `actions/{id}/analyze` combine deterministic results with optional provider narrative. The deterministic verdict is always primary.
- **State:** `llm_providers.reset_runtime_config()` and the breaker state are resettable for tests.

Adding a provider means adding availability/model helpers, a planner function returning `{"tool", "arguments", "reasoning"}`, an optional JSON-completion helper, and a branch in `_try_providers` / the routers. Availability failures must fall back to deterministic planning.

## 12. Frontend architecture

The console is a static SPA served by FastAPI: `GET /` returns `frontend/index.html`, static assets are mounted at `/static`, and the favicon at `/favicon.svg`. There is no build step and no external requests (fonts, scripts, icons are local or inline SVG), which keeps the CSP strict.

- `js/app.js` - bootstraps the session (`GET /auth/me`), hash router (`#/login`, `#/customer`, `#/dashboard`, `#/activity`, `#/threats`, `#/audit`, `#/approvals`, `#/agents`, `#/agents/:id`, `#/policies`, `#/sandbox`, `#/settings`), layout shell (role-aware navigation and counters), WebSocket live feed with reconnect, toasts. Action detail is opened as a modal from Activity.
- `js/api.js` - `fetch` wrapper (credentials same-origin, JSON handling, error normalisation, request IDs, 401 handling).
- `js/store.js` - minimal shared state and pub/sub for live counters, events and session.
- `js/ui.js` - `escapeHtml` plus DOM helpers, modal/drawer/toast primitives, formatters, badges, icons. Dynamic text interpolated into templates is passed through `escapeHtml`; generated markup contains no inline event handlers and no inline `style` attributes (the CSP has no `unsafe-inline`).
- `js/charts.js` - dependency-free SVG charts (donut, bars, sparkline) built with presentation attributes only.
- `js/views/*.js` - one module per page: `login`, `dashboard`, `agents`, `policies`, `approvals`, `activity`, `audit`, `alerts`, `sandbox`, `customer`, `settings`, plus `shared` components.
- `css/app.css` - theme tokens, layout and components.

Role-aware UI: the console hides or disables write actions for roles that cannot call them, but the server enforces every restriction independently (UI is convenience, not a security boundary).

## 13. Real-time events

`ws_manager.manager` keeps a set of authenticated WebSocket connections. `set_loop` stores the asyncio loop at startup; `broadcast_sync` schedules sends thread-safely from synchronous request handlers (gateway, routers, alerts). Dead sockets are dropped. Broadcast event types emitted by the backend include: `connected`, `pong`, `action_received`, `action_executed`, `action_blocked`, `execution_error`, `approval_required`, `approval_granted`, `approval_denied`, `approval_expired`, `agent_created`, `agent_updated`, `agent_kill_switch_changed`, `policy_created`, `policy_updated`, `policy_deleted`, `kill_switch_changed`, `settings_updated`, `llm_config_updated`, `alert_created`, `alert_acknowledged`, `company_database_reset`, `customer_chat_action`. `/ws` authenticates the operator session cookie before accepting; unauthenticated handshakes are closed with code `4401`.

## 14. Extension points

- **New protected tool:** add an `ArgSpec`-based `ToolSpec` to `tool_registry.TOOL_SPECS` (name, permission, classification, flags, base risk, arguments) and a dispatch branch in `tool_executor.execute_tool`. Add seed policies for it in `seed.py`. Until an explicit `ALLOW` policy exists the tool is denied by default, which is the intended safe rollout.
- **New policy:** via `POST /policies` or the console (admin only), `POST /policies/simulate` to dry-run, `POST /policies/assist` to draft from natural language (validated, never auto-saved).
- **New detector rule:** add a rule or pattern in `threat_detection.py`; findings are surfaced automatically in scores, explainability and alerts.
- **Risk model tuning:** adjust weight constants and bands in `risk_engine.py`; runtime escalation threshold is adjustable without a deploy via `PATCH /system/settings`.
- **New LLM provider:** see section 11.
- **New console view:** add `frontend/js/views/<name>.js` exporting a render function, register the route in `frontend/js/app.js`, add a sidebar entry. Keep generated markup free of inline handlers/styles.
