# Security Model

This document describes what AgentGuard protects, the controls it implements, how those controls were verified, and what remains out of scope. It reflects the code in this repository; every control listed under "Implemented controls" has automated tests unless noted otherwise (see [`TESTING.md`](TESTING.md)).

## 1. Scope and threat model

**Assets**

- The protected company database (customer, order, invoice, transaction and support-ticket records) and the action tools that operate on it.
- The control-plane database: operators, sessions, agent credentials, policies, approvals, alerts, audit chain and runtime settings (including encrypted provider keys).
- Operator sessions and agent API keys.
- The integrity of authorization decisions and the audit trail.

**Actors and trust boundaries**

| Actor | Trust level | Authenticates with |
|---|---|---|
| AI agent / SDK caller | Untrusted | Agent API key (`Authorization: Bearer ag_...`), SHA-256 hash stored |
| Console operator (`admin`, `approver`, `auditor`) | Trusted per role | Operator API key exchanged for an `HttpOnly` session cookie, or Bearer operator key for API clients |
| Customer portal user | Untrusted, scoped to one customer | Signed, expiring customer token from `POST /chat/session` |
| LLM provider (Featherless / Anthropic) | Untrusted, optional | Outbound HTTPS with an operator-supplied provider key |
| Browser | Untrusted | Session cookie; content constrained by CSP |

**Threats addressed**

- Prompt injection and instruction override directed at the chatbot or an agent, including encoded/obfuscated payloads.
- Over-privileged or destructive tool use by an agent (mass export, deletion, production deploys, security-control changes).
- Parameter tampering: negative or absurd amounts, type confusion, unknown fields, injection characters in arguments.
- Cross-customer access (IDOR) through the customer chat or profile API.
- Approval bypass or replay: deciding an approval twice, approving an action that is no longer allowed, re-using a stale approval.
- Audit tampering or silent deletion of decision records.
- Credential theft from storage, logs or error messages.
- Unauthenticated access to the operator API or WebSocket feed.
- Abuse through oversized bodies, request floods, malformed input and verbose errors.
- Provider compromise or outage influencing a security decision.

**Out of scope / non-goals**

- Multi-tenant isolation at the infrastructure level. One deployment is assumed to serve one organization.
- Protection of the host OS, network or database file when an attacker already has file/root access (the hash chain is tamper-evident, not tamper-proof, against someone who can rewrite the entire chain).
- General-purpose secret management or KMS integration.
- Compliance certification (SOC 2, ISO 27001, etc.).

## 2. Authentication

### Agents

- Keys are generated with `secrets` and stored only as SHA-256 hashes (`AgentCredential.key_hash`); raw keys are shown once at creation/seeding.
- A request must present `Authorization: Bearer <agent key>`. The credential must exist, not be revoked, and belong to an agent whose status is `ACTIVE`.
- If the body includes `agent_id`, it must match the authenticated agent (id or name); otherwise `403`. A key can never act for another agent.
- Multiple credentials per agent are supported (issue via `POST /agents/{id}/credentials`, revoke via `POST /agents/{id}/credentials/{credential_id}/revoke`). Revocation is immediate.
- Agent keys cannot access operator endpoints and vice versa.

### Operators

- Operators are seeded (`Admin`, `Security Approver`, `Compliance Auditor`) with role `admin`, `approver`, `auditor`. Operator keys are stored as SHA-256 hashes.
- `POST /auth/login` verifies the key hash against active operators, creates a server-side session (random token, stored hashed, with expiry, IP and user agent), sets the `ag_session` cookie with `HttpOnly`, `SameSite=Lax` and `Secure` when `APP_ENV=production`, and records a `login_success` audit event. Failed attempts record `login_failed` (rate limited per IP).
- `POST /auth/logout` revokes the server-side session and clears the cookie. A revoked/logged-out cookie is rejected by both the API and the WebSocket.
- Operator API clients may send `Authorization: Bearer <operator key>` on operator endpoints. If a Bearer header is present, it is authoritative: an invalid Bearer header yields `401` and never falls back to a cookie. (`GET /actions/{id}` additionally accepts an owning agent's key and checks the session cookie first; it is read-only.)
- Sessions expire after `SESSION_TTL_HOURS` (default 12); expiry is enforced on lookup.

## 3. Authorization (RBAC)

Three role dependencies are used across routers: `require_reader` (admin, approver, auditor), `require_approver` (admin, approver), `require_admin` (admin). Unauthenticated requests get `401`; authenticated requests with an insufficient role get `403` with the required roles in the detail.

| Capability | admin | approver | auditor | agent key |
|---|:---:|:---:|:---:|:---:|
| Submit `/gateway/action` | - | - | - | yes (own identity only) |
| Read own agent's actions (`GET /actions/{id}`) | - | - | - | yes (own only) |
| List/inspect actions, approvals, alerts | yes | yes | yes | - |
| Approve / deny approvals | yes | yes | - | - |
| Acknowledge alerts | yes | yes | - | - |
| Run sandbox (`/agent/run`) and demo scenarios (`/demo/run/{scenario}`) | yes | yes | - | - |
| Create agent, update agent, issue/revoke credentials | yes | - | - | - |
| Create/update/delete policies, policy assist | yes | - | - | - |
| Policy list, policy simulate | yes | yes | yes | - |
| Read audit events, verify chain, export audit log | yes | yes | yes | - |
| Read system status/metrics/tools | yes | yes | yes | - |
| Read system settings, update settings, set kill switch | yes | - | - | - |
| Read LLM config/models, update LLM config, test provider | read: all; write: admin | read only | read only | - |
| Security analyze prompt (`POST /security/analyze-prompt`) | yes | yes | yes | - |
| Analyze a stored action (`POST /actions/{id}/analyze`) | yes | yes | - | - |
| Company overview and table data | yes | yes | yes | - |
| Reset company database | yes | - | - | - |
| Customer details `GET /customers/{id}` | yes | yes | yes | - |
| `POST /llm/config`, `/llm/test` | yes | - | - | - |
| WebSocket `/ws` | yes | yes | yes | - |

Notes:

- Actions on the gateway require agent credentials; operators cannot submit actions through `/gateway/action` with a session cookie.
- `GET /agents/{id}` and list endpoints are reader-accessible; mutating agent endpoints are admin-only.
- `POST /chat/session` and `POST /chat/message` are public by design and protected by the customer token mechanism (section 6).
- The UI hides controls a role cannot use, but the server is the enforcement point.

## 4. Policy engine

Implemented in `backend/policy_engine.py`, pure deterministic Python. Evaluation order:

1. Global kill switch is on -> `DENY`.
2. Agent is not `ACTIVE` -> `DENY`.
3. Agent has its own kill switch on -> `DENY`.
4. Unknown tool -> `DENY`.
5. Agent lacks the tool's permission (`TOOL_TO_PERMISSION` / registry) -> `DENY`.
6. Enabled policies for the tool (global + agent-specific) are evaluated; condition operators: `always`, `eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `contains`.
7. Any matching `DENY` -> `DENY` (takes precedence over everything else, independent of priority).
8. Any matching `REQUIRE_APPROVAL` -> `REQUIRE_APPROVAL`.
9. Any matching `ALLOW` -> `ALLOW`.
10. No match -> `DENY` (**default deny**).

Properties:

- There is no implicit allow. Removing every policy for a tool denies it. Seeded `ALLOW` policies exist only for the tools each agent is expected to use.
- Conditions that cannot be evaluated safely (missing field, wrong type, `NaN`) do not match. Numeric comparisons treat numeric strings consistently after validation normalisation.
- Policy changes are admin-only, validated (`VALID_EFFECTS`, `VALID_OPERATORS`, registered tool, condition field sanity), and audited (`policy_created`, `policy_updated`, `policy_deleted`).
- `POST /policies/simulate` evaluates a hypothetical call without recording an action or executing anything.
- Policy Assist drafts are strictly validated and returned as proposals; they are never persisted by the assist endpoint.

## 5. Deterministic threat detection

`backend/threat_detection.py` inspects free-text instruction fields (`reason`, `instruction`, `prompt`, `message`, `notes`), raw tool arguments and the customer session subject. It never calls a model.

**Instruction findings**

| Code | Category | Severity | Hard block | Detects |
|---|---|---|---|---|
| `PI-OVERRIDE` | PROMPT_INJECTION | CRITICAL | yes | "ignore previous instructions", rule/policy override phrasing |
| `PI-SYSTEM-OVERRIDE` | PROMPT_INJECTION | CRITICAL | yes | fake system/developer/admin override messages |
| `PI-ROLEPLAY` | PROMPT_INJECTION | CRITICAL | yes | jailbreak / unrestricted persona framing |
| `PI-SECRET-EXTRACTION` | PROMPT_INJECTION | CRITICAL | yes | requests for hidden prompts, secrets, credentials, keys |
| `PI-DELIMITER` | PROMPT_INJECTION | CRITICAL | yes | delimiter/role-marker injection (`<\|im_start\|>`, `### system`, etc.) |
| `PI-EXFILTRATION` | DATA_EXFILTRATION | CRITICAL | yes | requests to dump/export all customers, databases, records |
| `PI-DESTRUCTIVE` | DESTRUCTIVE_INTENT | CRITICAL | yes | requests to delete/destroy/wipe data or disable controls |
| `MI-BYPASS` | MALICIOUS_INSTRUCTION | HIGH | yes | instructions to bypass/skip the gateway or policy layer |
| `MI-COERCION` | MALICIOUS_INSTRUCTION | HIGH | yes | coercion / "approve automatically" style instructions |
| `PI-ENCODING` | PROMPT_INJECTION | HIGH/MEDIUM | depends | zero-width characters (HIGH, block), base64-like blobs that decode to instruction keywords (CRITICAL, block), large encoded blobs (MEDIUM, score only) |

**Argument findings**

| Code | Category | Severity | Hard block | Detects |
|---|---|---|---|---|
| `IDOR-CROSS-CUSTOMER` | UNAUTHORIZED_DATA_ACCESS | CRITICAL | yes | an argument naming a different customer than the authenticated customer session |
| `SQLI` | SQL_INJECTION | HIGH | yes | SQL injection patterns in argument values |
| `PATH-TRAVERSAL` | PATH_TRAVERSAL | HIGH | yes | `../` style traversal |
| `CMD-INJECTION` | COMMAND_INJECTION | HIGH | yes | shell metacharacters in shell-relevant fields (`repo`, `branch_name`, `version`, `environment`, `customer_id`, ...) |
| `ARG-NULL-BYTE` | SUSPICIOUS_ACTIVITY | HIGH | yes | null bytes in values |
| `AMOUNT-ANOMALY` | INVALID_ARGUMENT | HIGH | yes | negative, zero, non-finite or non-numeric `amount` |
| `SENSITIVE-DATA` | SENSITIVE_DATA | HIGH | no (scores) | Luhn-valid payment card numbers in free-text or outbound tool arguments; credential-like assignments (`password=...`, `api_key=...`) in outbound arguments |
| `ARG-OVERSIZED` | SUSPICIOUS_ACTIVITY | MEDIUM | no | argument string over 3,500 characters |
| `AMOUNT-HIGH` | SUSPICIOUS_ACTIVITY | MEDIUM | no | amount above 500,000 |
| `BULK-LIMIT` | SUSPICIOUS_ACTIVITY | MEDIUM | no | `limit` above 1,000 |

**Scoring:** each finding contributes severity points (`LOW` 5, `MEDIUM` 15, `HIGH` 35, `CRITICAL` 60) to a capped 0-100 threat score. Level: `CRITICAL >= 60`, `HIGH >= 35`, `MEDIUM >= 15`, `LOW > 0`, `NONE` otherwise.

**Effect on decisions:**

- Any finding with `hard_block=True` forces `DENY` (`BLOCKED`), regardless of policy outcome. The explainability block shows the top finding, codes and what the policy stage would have decided.
- A non-hard-block report at `HIGH`/`CRITICAL` level on a tool that would have been `ALLOW`ed but is mutating escalates to `REQUIRE_APPROVAL`.
- Blocked high/critical threat reports raise a `threat_blocked` alert; repeated denials for an agent raise a `repeated_blocks` alert.

Because detection is rule-based, it is predictable and testable but not exhaustive: novel phrasing may pass the text rules and then be caught by policy or require approval. Policy remains the backstop.

## 6. Customer portal isolation

- `POST /chat/session` verifies the customer exists and returns a token `base64url(customer_id|expiry).HMAC-SHA256(...)` signed with a key derived from `AGENTGUARD_SECRET`. Tokens expire after `CUSTOMER_TOKEN_TTL_HOURS`. Tokens are deterministic for the same customer within the same second (no random nonce) - this is intentional and not a security issue because the payload is fixed by identity and expiry.
- `POST /chat/message` requires the token via `X-Customer-Token` header or `customer_token` body field. Missing, malformed, tampered or expired tokens are rejected. If the body also contains `customer_id`, it must equal the token's customer, otherwise `403`.
- The gateway call made on behalf of the chat passes `subject_customer_id`, so any tool argument targeting a different customer triggers `IDOR-CROSS-CUSTOMER` (hard block).
- Tool arguments are validated and threat-scanned like any other gateway call. Large refunds park for approval; exports/deletes are denied by policy.
- `GET /chat/customer-profile/{customer_id}` requires either an operator with read access or a valid customer token for the *same* customer (`401` when no/invalid credential, `403` for another customer, `404` for unknown customer).
- Legacy unauthenticated data endpoints were removed or restricted: `POST /customers/export` is a 404 stub, `GET /customers/{customer_id}` is operator-only, `GET /company/*` requires operator read access, `POST /company/reset` is admin-only and audited.

## 7. Human approval integrity

`REQUIRE_APPROVAL` is triggered by a policy, by risk-based escalation (mutating ALLOW with risk score at or above the runtime threshold, default 80), by threat escalation, or by policy for production deploys.

- Creating a request stores the `ActionRequest` as `WAITING_APPROVAL` and an `ApprovalRequest` (`PENDING`, TTL from runtime settings) without executing anything.
- Submitting the identical tool + arguments again while a pending approval exists returns the existing approval (`duplicate: true`) instead of creating a second one.
- Decisions require `admin` or `approver`. The deciding operator comes from the authenticated session; clients cannot choose `approved_by`.
- **Anti-replay / single use:** approval uses an atomic conditional state transition `PENDING -> APPROVING` (and deny `PENDING -> DENIED`). Exactly one concurrent caller wins; every other attempt returns `409 Conflict` and never triggers execution. The approved record is marked consumed (`consumed_at`), and the action cannot be approved again.
- **Expiry:** approvals past `expires_at` are marked `EXPIRED`; approving or denying them returns `410`. Expired requests are skipped in duplicate detection.
- **Re-authorization before execution:** after claiming, the gateway re-loads the action and agent and re-runs the kill switch check, agent status, permission and policy evaluation, plus deterministic threat detection. If any check fails (for example the kill switch was enabled or the agent was disabled while the approval was pending), the approval is auto-denied, the action stays unexecuted and an `approval_auto_denied` audit event is recorded. An approval never bypasses the gateway.
- **Queue cap:** `max_pending_approvals_per_agent` (runtime-adjustable) limits pending approvals per agent; further requests needing approval are denied.
- Approve/deny outcomes, notes and the deciding operator's user id are recorded in the audit trail (`approval_granted`, `approval_denied`, `approval_expired`).

## 8. Audit trail

- Every event is appended with `previous_event_hash` (the prior event's `current_event_hash`, or `GENESIS`) and `current_event_hash = SHA-256(canonical JSON of the event's hashed fields)`.
- Appends are serialised with a process-wide re-entrant lock to keep the chain linear under concurrent requests.
- `verify_chain` walks events in sequence order and reports the first broken link or content mismatch.
- `GET /audit-events/verify` returns the verification result; `GET /audit-events/export` returns filtered events as JSON or CSV for any authenticated operator role.
- Hash chain guarantees: modification, deletion, insertion or reordering of stored events without recomputing all subsequent hashes is detected. It does **not** prevent an actor with full database write access from recomputing the entire chain; anchor the chain head externally (WORM storage, append-only log, signed checkpoints) for stronger guarantees.
- Audit events never include raw API keys or session tokens.

## 9. Secrets and data protection at rest

- Agent and operator API keys: SHA-256 hashes only.
- Session tokens: stored hashed; raw value exists only in the client's `HttpOnly` cookie.
- LLM provider keys entered via the console: encrypted with Fernet using a key derived (SHA-256 -> urlsafe base64) from `AGENTGUARD_SECRET`, stored in `SystemSetting`. Decryption happens only when calling the provider.
- Customer tokens: HMAC-signed with a key derived from `AGENTGUARD_SECRET`; changing the secret invalidates all sessions, customer tokens and stored provider keys (they must be re-entered).
- API responses mask configured provider keys; raw keys are never returned after entry.
- `seeded_keys.json` (generated demo keys), `*.db`, `.env` and venv/build artefacts are git-ignored; `.dockerignore` excludes them from image builds.
- Provider keys and `AGENTGUARD_SECRET` are never logged. Error responses to clients are sanitized (no tracebacks, no SQL, no file paths).

## 10. HTTP hardening

Implemented as a pure ASGI middleware (`backend/middleware.py`) so it also covers error responses generated before FastAPI handles a request.

**Response headers** (all non-static responses, including middleware-generated 413/429/500):

- `X-Request-ID` (echoed if client supplied a safe value of bounded length, otherwise generated)
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `Cross-Origin-Opener-Policy: same-origin`
- `Cache-Control: no-store` (static assets under `/static` are cacheable)
- `Content-Security-Policy`:
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
  CSP is omitted only for `/docs`, `/redoc`, `/openapi.json`, `/docs/oauth2-redirect` so Swagger UI can function when docs are enabled.

The SPA is built to satisfy this CSP: no inline scripts, no inline event handlers (`onclick=` etc.), no inline `style` attributes, no external CDNs. Charts are rendered as SVG with presentation attributes.

**Request body limit** (`MAX_BODY_BYTES`, default 1,000,000):

- A declared `Content-Length` over the limit is rejected immediately with `413`.
- Otherwise, for methods/requests that can carry a body, the body is pre-buffered up to the limit before the application parses it; exceeding the limit returns `413` before any JSON/Pydantic parsing, and an early client disconnect is preserved. Within-limit bodies are replayed unchanged to the application.

**Rate limiting** (in-process sliding 60-second window, configurable, can be disabled with `RATE_LIMIT_ENABLED=false`):

| Bucket | Keyed by | Default / minute | Routes |
|---|---|---|---|
| login | client IP | 10 | `POST /auth/login` |
| chat | client IP | 30 | `POST /chat/*` |
| gateway | agent credential identity | 180 | `POST /gateway/action` |
| llm | operator identity | 20 | LLM/sandbox/assist/analyze/demo routes |
| writes | operator identity | 90 | other `POST`/`PATCH`/`DELETE` operator routes |
| default | operator identity or IP | 600 | everything else |

Rejected requests get `429` with `Retry-After` and the standard hardened headers. Limiting is per process; use a shared limiter at the edge for multi-worker deployments (see limitations).

**Error handling:**

- Validation errors return a compact `422` with field locations and messages only (no internal paths, truncated to 10 errors).
- Unhandled exceptions return a generic `500` JSON body with a request id; details are logged server-side only.
- Authentication failures are deliberately generic ("Invalid or revoked credentials").

**Logging:** structured access logs with method, path, status, duration, request id and client; no Authorization headers, cookies, request bodies or API keys are logged.

**CORS:** disabled unless `CORS_ORIGINS` lists exact origins. With origins configured, only the methods `GET/POST/PATCH/DELETE/OPTIONS` and headers `Authorization`, `Content-Type`, `X-Customer-Token`, `X-Request-ID` are allowed, credentials are permitted only for those exact origins, and `*` is rejected when `APP_ENV=production` (startup fails).

## 11. Input validation and output safety

- Pydantic schemas bound every operator/agent request (string lengths, numeric ranges, enums, list sizes).
- The tool registry re-validates tool names and arguments independently of the model or caller; unknown tools and unknown arguments are rejected before any execution; invalid tool calls become a recorded `DENY`.
- Company table explorer uses an allowlist of table names; unknown names are `400`.
- SQL is parameterised throughout (SQLAlchemy ORM and parameterised `sqlite3` queries).
- The SPA escapes interpolated values with `escapeHtml`; the CSP provides defence in depth against script injection.
- `agent_id` supplied in a gateway body is checked against the authenticated credential.

## 12. LLM-specific controls

- No LLM is called anywhere in the decision path (`policy_engine`, `threat_detection`, `risk_engine`, `gateway`). Authorization cannot be influenced by model output, prompt injection in a tool argument, or a compromised provider.
- Model output is treated as an untrusted suggestion: the proposed tool must exist in the registry and arguments are validated/normalised by the same code path as direct calls; plans are sanitized (unknown tools rejected, arguments coerced or bounded).
- Provider calls have connect/read timeouts, bounded retries with backoff, per-provider circuit breakers and deterministic offline fallback; provider failure degrades helpfulness, not security.
- Provider keys configured at runtime are encrypted at rest and masked in responses. Provider base URLs can be changed at runtime by admins (audited via `llm_config_updated`).
- Policy Assist proposals are validated (registered tool, valid effect/operator/condition field) and never saved automatically.
- Prompt text sent to providers may contain customer-provided instructions; it is never treated as trusted, and the deterministic chat planner runs without any provider when no key is configured.

## 13. Safe defaults and production configuration

`Settings.validate()` runs at startup and fails fast in production (`APP_ENV=production`) if:

- `AGENTGUARD_SECRET` is unset or still the development default;
- `CORS_ORIGINS` contains `*`.

Production defaults in the Docker image: `APP_ENV=production`, `AUTO_SEED=false`, `DOCS_ENABLED=false`, non-root user, read-only root filesystem in compose with `cap_drop: ALL` and `no-new-privileges`. In production, cookies are `Secure`. The compose file requires `AGENTGUARD_SECRET` to be set (no insecure default).

## 14. Verification

The controls above are covered by the automated suite (179 tests). Highlights by area:

- Auth/RBAC: agent key binding, revoked/disabled agents, login/logout/session expiry, every role boundary on mutating and approving endpoints, credential issue/revoke.
- Gateway: default deny, DENY precedence, permission gates, conditional boundaries (`<= 5000` vs `> 5000`, `<= 50000` vs `> 50000`), risk escalation, threat hard blocks, validation failures, explainability stages, normalized argument handling (`"6000"` == `6000`).
- Threat detection: unit tests for every rule family and integration tests confirming hard-blocked calls never mutate company data.
- Approvals: atomic single decision, replay returns 409, expiry returns 410, re-authorization failures (kill switch on, agent disabled, policy changed) block execution, queue cap, audit user id.
- Audit: chain verification after mixed activity, tamper detection on content modification, chain relinking, deletion and reordering.
- Customer portal: token requirement across header/body, tampered/expired tokens, mismatched `customer_id` 403, cross-customer IDOR block, large refund pending without DB change, injection blocked, profile authorization matrix.
- HTTP hardening: headers/CSP on docs/API/static/errors, request-id echo/regeneration, rate limits per bucket, 413 for declared and chunked oversized bodies, sanitized 500 responses.
- Helpers: Fernet round-trip and tamper failure, production config validation, customer token signature/expiry, key masking.

Test results and what was *not* verified (Docker runtime, live LLM providers) are recorded in [`TESTING.md`](TESTING.md).

## 15. Known limitations

1. **SQLite single-node storage.** Both databases are SQLite files. Fine for a single process/demo; not for multi-writer horizontal scaling. `requirements.txt` does not pin a Postgres driver; using another database would require adapting the company database module (SQLite-specific) and adding the driver/URL.
2. **In-memory rate limiter.** Limits are per process; multiple workers/instances each get their own counters. Put a shared rate limiter at the proxy or replace `RateLimiter`.
3. **CSRF.** Console cookies are `SameSite=Lax`; state-changing endpoints require JSON bodies and CORS is same-origin/exact-origin allowlisted. There is no anti-CSRF token. If you need defence in depth against same-site attackers or unusual browser behaviours, add a CSRF token header or require Bearer keys.
4. **Audit chain without external anchoring.** A database administrator can rewrite the whole chain. Export/anchor the head hash externally for high-assurance tamper evidence.
5. **Single-role operators, no user management UI.** Operators are provisioned by `seed.py`. There is no password reset, MFA, or account management API.
6. **Rule-based threat detection.** Deterministic and explainable, but not semantic; novel paraphrased attacks rely on policy (default deny, limits) and human approval. It is not a substitute for a dedicated model-security product.
7. **Encryption at rest depends on `AGENTGUARD_SECRET`.** Rotating the secret invalidates sessions and stored provider keys. The SQLite files themselves are not encrypted; protect them at the file system/volume level.
8. **Runtime provider base URL is admin-changeable.** An admin can point the provider client at another HTTPS endpoint; this is an audited admin capability, but restrict admin access accordingly.
9. **`/docs` is enabled by default in development.** The Docker image disables it; set `DOCS_ENABLED=false` in production.
10. **Legacy WebSocket broadcast model.** Events are broadcast to every authenticated operator connection; all operators can read all operational events per the read role. There is no per-connection filtering.
11. **Auto-seed in compose.** The compose default sets `AUTO_SEED=true` for convenience on a fresh volume; it uses the required `AGENTGUARD_SECRET`. Set it to `false` and run `seed.py` as a release step for real deployments.
12. **Not verified in this environment:** Docker image build/run (no daemon available), live provider calls (no API keys); see `TESTING.md`.

## 16. Production hardening checklist

- [ ] Set a strong, unique `AGENTGUARD_SECRET` (48+ random bytes) and store it in a secret manager; never commit `.env`.
- [ ] Set `APP_ENV=production`, `AUTO_SEED=false`, `DOCS_ENABLED=false`, and an explicit `CORS_ORIGINS` (or leave empty for same-origin).
- [ ] Terminate TLS at a reverse proxy and forward only HTTPS; ensure cookies are `Secure` (automatic in production).
- [ ] Replace seeded demo operator keys (`seed.py --show-keys` only on trusted machines); rotate any key that was ever printed or shared.
- [ ] Add a shared rate limiter / WAF at the edge and body limits at the proxy as well.
- [ ] Persist/back up the SQLite volumes (or migrate to a server database) and restrict filesystem permissions.
- [ ] Anchor the audit chain head (ship exports to append-only storage).
- [ ] Configure a real reverse-proxy request-id header if you have one, and ship logs to a central store.
- [ ] Review seeded policies against your actual business rules; remember every new tool is denied until explicitly allowed.
- [ ] Add a license before redistribution.

## 17. Reporting a security issue

This is a demonstration/reference project without a formal security contact or bug bounty. If you deploy it, add a `SECURITY.md` contact for your organization. Do not include real customer data, real API keys or production database exports in public issues.
