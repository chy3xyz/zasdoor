# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.5.3] - 2027-01-02

### Changed

- **Upstream dependency upgrade**: zmodu v0.47.0 -> v0.48.0 and zent
  v1.2.1 -> v1.3.0 (non-breaking). Verified with the v0.48.0 CLI (`zmodu verify`,
  `zmodu audit`, `zmodu harden` — blocking findings lowered from 18 to 1 via
  upstream superadmin-guard advisories, replacing AI key-encryption nonce
  generation with OS CSPRNG `std.Io.randomSecure`, and documented inline
  exemptions on six verified false-positive tenant-identity heuristics).
- **Pagination and write best practices (zent 1.3.0)**: all OFFSET paginations
  now include an `id` unique tiebreaker in `ORDER BY` (`paged()` adds no implicit
  order; second-granularity `created_at`/`updated_at` or repeated `name` sorts
  could otherwise duplicate/skip rows across pages). Seven `paginatedWithOptions`
  callers on non-unique sort columns switched to `Query` + two-key `OrderBy` +
  `q.paged()` (one round trip instead of `Count()` + `All()`, identical return
  shapes and `page_size=0 -> 10` default). `UserStore.updateAdminUser` uses
  `SaveOne()` (`error.NotFound` instead of silent zero-row success) and typed
  `setFieldValue`. Rate limiter upsert uses `zent.sql_statement.renderArgs`.
  Updated `docs/development-guide.md` (`SaveOne`, tiebreakers, `renderArgs`,
  `renderScoped` note, `.Sensitive()` serialization rule).
- **Simplified SQL persistence boilerplate with `crud_helpers`**: across the
  module `persistence.zig` files (~730 `_ = try` builder sites reduced to ~100),
  replaced repetitive `Create`/`Update`/`Delete`/`Query` + `defer deinit` +
  `setFieldValue`/`Where` chains with `crud.create`, `crud.update` (returns
  matched rows and handles MySQL matched-vs-changed fallback internally),
  `crud.delete`, and `client.x.deinitRow` / `client.x.deinitRows`. Public store
  signatures, CAS single-statement semantics, transaction boundaries,
  explicit `now` timestamps and allocator ownership are unchanged; conditional
  `?T` optional patches keep `if` + `setFieldValue` so `null` is never written
  by accident. Added round-trip tests activating 9 previously unreferenced
  store helper methods (209 tests total). Updated `docs/development-guide.md`
  §3.1 / §3.3 to document the simplified idioms (215 unit tests total).
- **Service layer SQL boundary**: the only module service code issuing SQL
  directly — `eventstore/service_user_snapshot.zig` (`getSnapshot` / `saveBlob`
  on `projection_state`) — now delegates to new `EventStore.getProjectionBlob`
  / `upsertProjectionBlob` methods in `eventstore/persistence.zig` (update-first
  `crud.update` with insert fallback instead of a pre-read `crud.first`).
  Module `service*.zig` files now contain zero direct SQL calls. Added a
  service-layer boundary check (`service*.zig` SQL-free) and CI `lint-size` /
  `lint-fmt` gates (`db_link.zig` included in `zig fmt --check`).

### Fixed

- **CI and Release workflow failures**: added missing barrel re-exports in
  `web/src/api/mfa/index.ts` (`deleteIdp`, `updateIdp`, `listPublicIdps`,
  `startIdpLogin`) and `web/src/api/auth/index.ts` (`exchangeSamlTicket` plus
  request/result types) that caused `tsc --noEmit` TS2305 errors in the CI
  Frontend job. Verified locally with `typecheck` (0 errors), `vitest` (38/38)
  and `rsbuild build`. For the Linux backend header conflict
  (`-isystem` vs `-I` on `/usr/include/postgresql`), `db_link.zig` now passes
  `use_pkg_config = .no` to `linkSystemLibrary` (matching zmodu's shared
  `db_link` fix) so pkg-config cannot inject a duplicate `-I` alongside our
  explicit `addSystemIncludePath` and library paths.
- **`CacheService.getOrSet` mixed ownership / leak**: the helper previously
  returned a cache-owned borrowed slice on hit and a fresh loader-allocated
  slice on miss (leaking the cache's copy allocation in `set`). It now takes an
  explicit `allocator` and returns a caller-owned slice on both paths, with
  `errdefer` cleanup; unit test asserts loader runs once and 0 leaks.
- **Event projection stream draining and allocator pairing**: `EventStore.eventsAfter`
  previously returned an empty slice whenever more than `limit` rows were pending
  and ran an unordered `crud.all` with no SQL `LIMIT` — stalling projection workers
  forever once backlog exceeded their batch size (100). It now runs a single
  `WHERE id > ? ORDER BY id ASC LIMIT ?` query and always returns up to `limit`
  events. `replayAll` and `runProjection` now release store-produced event rows
  with `store.allocator` (the producer allocator) rather than caller/service
  allocators; `runProjection` also carries folded state across batches and logs
  cursor/fetch DB errors instead of silently swallowing them.

## [0.5.2] - 2026-12-30

### Changed

- **Modulith module boundaries**: every module now declares its real
  cross-module `dependencies`, imports only other modules' public service
  surfaces, and keeps persistence private. `zmodu verify` and `zmodu doctor`
  pass with no boundary findings (previously 100 blocking findings). Added the
  missing `eventstore/api.zig` and renamed persistence-backed helper files to
  `service_*.zig` (`eventstore/service_command.zig`,
  `eventstore/service_user_projection.zig`, `eventstore/service_user_snapshot.zig`,
  `mfa/service_idp.zig`, `mfa/service_webauthn.zig`). User/IAM session hooks,
  audit coupling and shared auth middleware were decoupled to remove module
  cycles; `audit` and `mail_template` are no longer marked internal because
  other modules legitimately depend on them.

- **Upstream dependency upgrade**: zmodu v0.44.0 -> v0.45.0 and zent
  v1.0.0 -> v1.1.1. The PostgreSQL pool keeps using `productionRecommended()`,
  which now health-checks connections at most every 5s instead of pinging on
  every borrow.
- **Upstream dependency upgrade**: zmodu v0.45.0 -> v0.46.0 and zent
  v1.1.1 -> v1.2.0. Non-breaking bump; brings faster PostgreSQL session reset
  (`DEALLOCATE ALL` folded into one round trip), `QueryBuilder.apply` /
  `setFields`, and a fix for module graph comptime quota at 46+ modules.
- **Upstream dependency upgrade**: zmodu v0.46.0 -> v0.47.0 and zent
  v1.2.0 -> v1.2.1 (non-breaking). Adopted zent 1.2.1 best practices: canonical
  `zent.codegen.QueryOptions` for `QueryBuilder.apply`, and
  `zent.sql_statement.render` for the DB rate limiter upsert (portable `?`
  placeholders with automatic placeholder-count and mixed-placeholder checks,
  replacing manual dialect translation). Rate limiter cursor null now checks
  `rows.nextError()` before returning a generic failure. Verified with the
  upstream `scripts/check-ai-sql.sh` raw-SQL linter and the zmodu 0.47.0 CLI.
- **Database best-practice pass**: PostgreSQL `/metrics` now exports
  `zent_pool_*` and `zent_slow_query_*` families via zent's pool metrics
  `Bridge` (slow-query threshold 500 ms; `preserve_prepared_on_reset` stays
  off). Hot reads use `Select` column projection and batched `IN` role lookups
  instead of N+1 queries; `claimNext` and `requeueStale` save round trips on
  task claim/requeue; recovery codes are generated with one `BulkInsert`;
  SAML assertion replay relies on the unique constraint instead of
  check-then-insert. Multi-field writes adopt `setFields` and `Query.apply`.
  Updated `docs/development-guide.md` (`setFields`/`apply`/`paged` semantics,
  `BulkInsert` vs `crud.batchCreate`).
- **Runtime and query baselines**: `src/main.zig` wires
  `pub const panic = zmodu.panicHook` (request-context panic logging).
  File-backed SQLite connections enable `PRAGMA journal_mode=WAL` before
  migrations. User `listUsers` uses `q.paged()` to fold count into the page
  query (2 round trips to 1); `file.save` skips its post-insert re-select; `ai`
  provider resolution fetches only the first enabled provider instead of 100
  rows; `eventstore` `appendNew` no longer counts the stream twice and
  `getPosition` projects only `last_sequence`.

### Added

- **Keyset cursor endpoints for growing tables**: added non-breaking
  `GET /api/v1/ai/runs/cursor` (admin, optional `user_id` filter) and
  `GET /api/v1/notifications/cursor` (optional `unread=1` filter), both backed
  by `crud.cursorPage` on `id` and returning `{ list, next_cursor, has_more }`.
  Existing offset endpoints are unchanged; documented in `docs/openapi.yaml`.

### Fixed

- **MFA fail-open on login DB errors**: `mfaRequired` and `userHasMfa` now
  propagate store errors and the login handler aborts with HTTP 500 (revoking
  the provisional session) instead of skipping the MFA challenge and issuing a
  full JWT. Similarly, `authz` role-loading errors now propagate in
  `authorizeDetailed` instead of silently skipping matching `role:` deny
  policies, and user token DB faults surface as `Unexpected` (500) instead of
  `InvalidToken` / `InvalidCredentials`.
- **Recovery code regeneration contract**: generating new recovery codes now
  deletes prior unused codes and inserts the new batch in one transaction,
  matching `docs/openapi.yaml` ("invalidates all previous codes").
- **Agent budget overspend / lost updates**: `consumeBudget`, `resumeBudget`
  and period rollover now use compare-and-swap `UPDATE`s on `(agent_id,
  period_start, used)` with bounded retries instead of read-modify-write
  overwrites; `agent_usage` initial rows are created with the agent in one
  transaction and broken unused `incrementUsage` was removed.
- **AI approval stuck state and leaks**: approval argument validation and
  target-user checks now run before marking `approved`; notification-skill
  approval status update and notification insert commit in one transaction.
  Fixed user rows returned by `user_svc.getUserById` being freed with request
  arena allocators (which leaked on chat and approval paths) and a shallow-copy
  dangling-string hazard in provider resolution. `getSession` DB errors now
  return 500 rather than a misleading 404.
- **Wallet binding isolation**: `bindWallet` refuses cross-tenant wallets and
  rebinding a wallet already bound to another user (`404` / `409`), claims
  unbound wallets via CAS, and creates new bindings in one `INSERT` instead of
  three statements. SIWE login rejects wallets bound under a different tenant.
- **Multi-write atomicity and cleanup**: admin `updateUser` applies profile,
  verified, and admin flags in one statement; `verifyEmail` consumes the token
  (first, by id, inside a transaction) and marks verified atomically;
  `deleteRole` cascades `role_assignment` and `deleteApplication` cascades its
  `application_id` child rows in transactions; SCIM inactive user creation
  inserts with the final `token_version` directly; `assignRole` verifies target
  user tenant ownership. OAuth family-revocation and decision-recording
  failures are logged rather than silently swallowed. Fixed dangling stack
  pointers in `src/modules/agent/tests.zig` fixture construction.

- **Token and credential single-use races**: OAuth refresh-token rotation,
  device-code resolve/consume, WebAuthn challenge consumption, and MFA
  recovery-code redemption are now atomic compare-and-swap `UPDATE`s that
  check affected rows before issuing tokens / returning success. Concurrent
  replays return invalid-grant / mismatch and refresh-token reuse revokes the
  token family. Removed `catch {}` / DB-error-to-null swallowing on OAuth
  device flows, Web3 SIWE nonce consumption, and recovery-code verification.
- **Cross-tenant group membership deletion**: `deleteGroup` now deletes group
  and membership rows inside one transaction and only removes memberships
  when the tenant-scoped group delete actually matched a row.
- **Password change atomicity and allocator mismatch**: password hash update
  and `token_version` bump commit in one transaction (so old JWTs are revoked
  atomically); fixed `changePassword` freeing a store-allocated hash with the
  security module's allocator; fixed password hash projection and login
  session reuse to drop redundant user-row queries. `tenant.update` and
  `updatePolicyScoped` no longer report unconditional success for
  cross-tenant or non-existent rows.

## [0.5.1] - 2026-12-28

### Changed

- **Upstream dependency upgrade**: zmodu v0.43.11 -> v0.44.0 and zent
  v0.97.6 -> v1.0.0. Adapted `/metrics` rendering to `HttpMetricsCollector`'s
  lock-free atomic counters and snapshot API.

## [0.5.0] - 2026-10-18

### Security

- **CAS consumption**: authorization codes, federated login states, SAML
  tickets and SIWE nonces are now consumed with `WHERE used=false` and an
  affected-row check, closing concurrent double-consume races.
### Changed

- **Signed consent tokens**: `/oauth/authorize` issues an HMAC-signed, 5-minute
  consent token bound to user+client+scope; approval requires that token
  instead of a client-supplied boolean. The legacy `consent_granted` parameter
  is no longer accepted.
- **Proxy-header trust knob**: `ZASDOOR_TRUST_PROXY_HEADERS=false` stops
  per-IP rate limiting from trusting client-supplied X-Real-IP/Forwarded-For.
### Security

- **OAuth authorization-code client binding**: code exchange now requires
  confidential-client authentication (or PKCE for public clients) and verifies
  the code belongs to the presenting client — closes client impersonation.
- **SCIM tenant isolation**: every SCIM lookup is scoped to the authenticated
  tenant; cross-tenant users return 404 instead of being modified.
- **SAML unsolicited-response rejection**: RelayState is mandatory and must
  match a valid unused login state.
- **OIDC claim injection**: ID-token and userinfo string claims are JSON-escaped
  (quote/backslash/control chars); added regression test.
- **SIWE token revocation**: wallet-login JWTs now carry tenant + token_version
  so tokenVersionGuard and SCIM deactivation can invalidate them.
- Request-handler `unreachable` panics replaced with graceful 500 responses.
### Added

- **Instance management UI**: admin page to list/create/edit/delete instances
  with validated `config_json` editing (SMTP overrides).
- **Terraform examples** under `deploy/terraform/` (validated with terraform
  fmt/init/validate/plan) for bootstrapping organizations, projects, apps,
  roles and role assignments via the HTTP provider.
### Added

- **SAML signature-wrapping regression tests**: multiple Signature nodes,
  missing SignedInfo and non-exclusive c14n algorithms are all refused
  before any crypto runs.
### Added

- **SCIM 2.0 user provisioning**: fail-closed `/scim/v2/Users` endpoints with
  hashed bearer tokens, RFC 7644 bodies, userName→email mapping and
  deactivation via token_version bump + IAM session revocation.
- **Instance config activation**: active Instance.config_json now overrides
  SMTP settings at startup; Helm chart under `deploy/helm/zasdoor/` with
  HPA/Ingress/NetworkPolicy options and validated by helm lint/template.
### Added

- **Performance baseline**: `scripts/bench-http.sh` (wrk) and
  `docs/benchmark.md` with reproducible ReleaseSafe throughput numbers.
- **OTLP/HTTP JSON export**: lightweight per-request span exporter behind
  `ZASDOOR_OTLP_ENDPOINT`; no dependency on a full OpenTelemetry SDK and
  export failures are best-effort.
### Added

- **SAML assertion hardening**: Reference/DigestValue verification (exclusive
  c14n of the signed element with enveloped Signature removed) and assertion
  condition validation (Issuer, Audience, Recipient, bearer confirmation,
  InResponseTo, NotBefore/NotOnOrAfter with 60s skew). ACS only issues a
  ticket after both signature and digest checks pass.
### Added

- **HA / shared infrastructure**: database-backed shared rate limiter
  (`services/rate_limit_db.zig`) mounted globally; cross-instance buckets with
  fail-closed semantics and a purge job. No Redis dependency required.
- **Event sourcing deepening**: CommandBus with OCC + retry is now used by
  UserService domain writes; a materialized user snapshot projection is
  maintained and replayed at startup.
- **Ecosystem**: generated-style TypeScript SDK under `sdk/typescript/`
  (typed client, envelope handling, all major API groups), plus Docker
  Compose and Kubernetes manifests under `deploy/`.
### Changed

- **Upstream dependency upgrade**: zmodu v0.43.8 -> v0.43.11 and zent
  v0.97.3 -> v0.97.6; project toolchain/CI/Docker now pin Zig 0.17.1
  (zmodu v0.43.10 requirement; macOS arm64 SafeAllocator deadlock fix).
  No API break for existing callers. zent v0.97.5/6 add Query.Modify/Scan/
  Aggregate and fix wide-struct comptime quotas. Dependencies are now
  pinned with `git+https` tag URLs (content hashes unchanged).

### Added

- **SAML login loop**: PEM pin parsing + RSA-SHA256 SignedInfo verification,
  ACS that exchanges a signed Response for a one-time ticket, and
  `POST /api/v1/auth/saml/exchange` minting the platform JWT. Replay cache
  and single-use ticket tests included. Reference digest verification is still
  pending (documented in docs/saml.md).

### Added

- **SAML SP core (partial)**: SP metadata + AuthnRequest generation
  (`GET /saml/{id}/metadata`, `/login`), fail-closed config parser, replay /
  one-time-ticket tables with CAS and cleanup. ACS answers 501 until XML-DSig
  verification is implemented — no unauthenticated assertion can issue a token.

### Added

- **SAML P0 spike (go/no-go)**: pure-Zig XML parser (`src/modules/saml/xml.zig`)
  and exclusive c14n (`c14n.zig`) prototypes pass 33 golden-vector/negative
  tests cross-checked with libxml2. Verdict: GO for pure Zig; no libxml2
  dependency needed. See `docs/saml.md` for the production hardening plan.

### Added

- **Argon2id password hashing**: new passwords use Argon2id (PHC format,
  `ZASDOOR_PASSWORD_ARGON2ID=true` to opt in); legacy PBKDF2 hashes remain
  verifiable, enabling gradual migration without a forced reset.
- **OAuth consent screen**: `/oauth/consent` page lists requested scopes,
  approves by retrying `/oauth/authorize` with `consent_granted=true`
  (following the 302), and denies with `error=access_denied`.

### Added

- **Web3 multi-chain + DID**: wallets support `evm`, `solana`, `btc` and
  custom chains with per-chain address validation; deterministic
  `did:zasdoor:<chain>:<address>` identifiers are exposed via
  `GET /web3/wallets` and `GET /web3/did/resolve`.
- **Admin console pages**: sessions (revoke one/all), roles, groups/membership
  and domains (one-time verification token + verify form), with 79 new i18n
  keys per locale (508 total, exact parity).

### Added

- **P2 developer experience**: zh/en i18n for the SolidJS console (429 keys,
  95%+ coverage, persisted locale + switcher), SDK/API developer docs
  (`docs/sdk.md`, `docs/api-examples.md` with 13 curl flows), and keyset
  cursor pagination for audit logs (`GET /audit-logs/cursor`).

### Added

- **P1 domain layer**: Instance, Group/GroupMember and Domain with verification
  token (hash-only storage), admin CRUD under `/iam/instances`, `/iam/groups`
  and `/iam/domains`. All store lookups are tenant-scoped.
- **Event sourcing activation**: user domain writes append immutable facts
  (`user.registered`, `user.contact.updated`) to the Event Store; a
  `users_activity` projection builds an independent read model and is advanced
  by the scheduled projection worker.
- **Agent capability/budget enforcement**: `POST /agents/{id}/invoke` enforces
  the agent's capability allow-list and atomically charges its period budget;
  token issuance and deactivation are capability-gated as well. Rejections
  map to 403 (capability/expired) and 429 (budget). Fixed agent JWT payloads to
  be valid JSON.

### Security

- **P0 IAM hardening**: authorization policies are now enforced on all
  protected module routes via a middleware that maps HTTP method to read/write
  and refuses DENY decisions (UNKNOWN defers to existing admin guards); the
  IAM/OAuth/AuthZ query paths use tenant-scoped store methods to close IDOR
  gaps; password login and OAuth grants now record real IAM Session rows
  (device/IP/UA/auth_method) so revocation endpoints have data to act on; and
  a tenant MFA policy now blocks first-factor-only login, requiring
  `POST /mfa/login/finish` with a TOTP code.

### Changed

- **Upstream dependency upgrade**: zmodu v0.39.11 -> v0.43.8 and zent v0.91.0
  -> v0.97.3. zmodu renamed ZigModu -> zmodu in v0.41 (dependency key, module
  name, imports, env prefix and tarball hash prefix), so every `@import("zigmodu")`
  is now `@import("zmodu")`. v0.40 removed `http.RouteGroup` /
  `Server.group`: modules take `anytype` route groups and main/tests
  mount via `Router(void).init(io, allocator, &server, &state).scope(prefix)`.
  zent v0.97 is an internal layer/DAG refactor with unchanged export paths;
  its pool no longer holds a mutex across connection handshakes and reports
  the oldest borrow age for leak diagnosis.

### Added

- **OAuth 2.0 Device Authorization Grant (RFC 8628)**: `POST
  /oauth/device_authorization` returns a `device_code`, a human `user_code`
  (XXXX-XXXX) and verification URIs; `POST /oauth/device` approves/denies the
  code while signed in; `POST /oauth/token` with
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` polls with
  `authorization_pending` / `slow_down` / `access_denied` / `expired_token`
  semantics, and is single-use. Discovery advertises the endpoint + grant.
- **OAuth 2.0 Token Exchange (RFC 8693)**: `POST /oauth/token` with
  `grant_type=urn:ietf:params:oauth:grant-type:token-exchange` exchanges a
  `subject_token` (access / ID / JWT) for a new access token; an optional
  `actor_token` adds the delegation `act` claim, `audience` sets the new
  token audience, and `scope` may only be downscoped. Responses carry
  `issued_token_type`; discovery advertises the grant.
- **WebAuthn / Passkey (ES256)**: register and authenticate passkeys. New
  `WebauthnCredential` / `WebauthnChallenge` tables, a minimal CBOR decoder
  (`mfa/cbor.zig`), registration + assertion verification, public passkey
  login issuing a session JWT, credential list/delete, and config
  (`ZASDOOR_WEBAUTHN_RP_ID` / `_RP_NAME` / `_ORIGIN` / `_CHALLENGE_TTL`).
  Public login endpoints are per-IP rate-limited; attestation `none` only.
- **Authorization policy engine (P2)**: a `Policy` table with nullable
  `allow`/`deny` effects, `*` / `user:<id>` / `role:<key>` subjects,
  resource/action wildcards, priority and tenant scoping. Explicit policies
  are evaluated deny-first before the RBAC fallback; `POST /iam/authz/check`
  now returns `source` and `policy_id`, and admins manage policies at
  `/iam/authz/policies` (GET/POST/PUT/DELETE). Policies accept an optional
  JSON `condition` (`org_id`/`project_id`/`resource_id`), and every decision is
  recorded in `AuthzDecision` for audit (`GET /iam/authz/decisions`, 30-day
  scheduled purge).

### Changed

- **CI/release**: `mlugg/setup-zig` upgraded from v1 to v2 — the v1 action no
  longer runs on GitHub-hosted runners, which had broken every backend CI and
  release build (frontend jobs were unaffected).
- **Dependencies fetched from git instead of sibling checkouts** — zmodu
  **v0.39.11** and zent **v0.91.0** are now `.url` + `.hash` entries in
  `build.zig.zon` (tagged tarballs), replacing `.path` entries that pointed at
  `../../../zig_ws/*`. `zig build` clones and unpacks them into `zig-pkg/`, so
  the build no longer depends on a particular directory layout around the
  repository. CI, release and the Dockerfile drop their "recreate the sibling
  dependency layout" steps and their `ZIGMODU_SHA` / `ZENT_SHA` pins, which
  were still naming v0.39.6 / v0.83.0 and are now redundant with the manifest
  hashes; `zig-pkg/` is gitignored and was already in `.dockerignore`.
- **Adapt to Zig 0.17.0 stable** (deps were then zmodu
  **v0.39.6** and zent **v0.83.0**). Breakages addressed:
  - `std.Io.net.Stream.read` destructures its `net_read` result as a tuple,
    but Zig 0.17.0's `Io.Operation.net_read` yields a `Stream.ReadResult`
    struct, so the helper fails to compile when instantiated. The SMTP
    `readLine` path now calls `readWithControl` (same single-byte, unbuffered
    syscall) and reads `data_len`.
  - zmodu middleware factories that allocate per-instance state are now
    fallible (`error{OutOfMemory}!Middleware`): `http_middleware.cors`,
    `http_middleware.securityHeaders` and
    `tracing_middleware.rateLimitPerClient`; call sites propagate with `try`.
  - `SecurityModule.verifyPassword` returns `PasswordError!bool`
    (zmodu v0.33.4+): login, password-reset, email-verification and
    change-password now surface an undecodable stored hash (or a decode-time
    allocation failure) as `error.Unexpected` → HTTP 500 instead of
    answering "wrong password". The OAuth client-credentials path logs it and
    fails closed as `invalid_client`.
  - The `changePassword` unit test stored a placeholder `"hash"`, which the
    new API reports as corrupt; it now stores a real PBKDF2 hash and checks a
    genuinely wrong password.
- **Sync with upstream `chy3xyz/zenaipa` v0.2.3** (this fork diverged at
  v0.2.2). Upstream's dependency bumps (zent v0.67 / zmodu v0.20.1) are
  already superseded here (zent v0.83 / zmodu v0.39.6), so only the
  dependency-independent patterns were ported:
  - `src/schema.zig`: all tables in **one** `buildGraph` (zent raised the
    comptime branch quota in v0.29.4; the split was stale guidance and blocked
    cross-table `WithEdge`).
  - JSON write endpoints use `bindJsonLoose` (snake_case/camelCase and `null`
    tolerant) instead of strict `bindJson` — 34 endpoints across 11 modules.
  - `ai.quotaForUser` uses `SumOrZero`: an empty rolling window folds SQL NULL
    to 0 instead of `error.TypeMismatch`.
  - `mail_template.upsert` is a single `SaveOrUpdateOnWith` on the unique
    `code` (atomic, keeps row id / `created_at`) instead of exists-then-write.
  - `task.requeueStale` re-queues within-budget claims with one
    `UPDATE ... WHERE id IN (...)` (`zent.sql.In`).
  - File uploads run through zmodu `UploadGuard.check`: bytes are sniffed so
    active content (SVG/HTML) renamed to `.txt` is refused; extension + size
    checks share one call. `FileTypeNotAllowed` maps to **400**, not 500.
  - Ported the matching upstream tests (quota empty window, batch requeue +
    `countByStatus`, UploadGuard rename bypass); backend suite 79 → **81**.
- **Borrow upstream `chy3xyz/zenaipa` v0.3.0 hardening** (an
  engineering-practice release; its dependency bumps were already in place
  here):
  - New `src/http/url_guard.zig`: an OWASP API4 SSRF baseline for AI provider
    endpoints (write-path validation on create/update plus a pre-outbound
    re-check in `ai/service.zig`, so rows written earlier cannot bypass it);
    userinfo and literal loopback/private hosts are rejected.
  - AI admin routes now also run `tokenVersionGuard`; AI API frees store rows
    with the owning store allocator instead of the request arena (a silent
    leak); three `@errorName` client leaks replaced with generic messages.
  - Upload names are sanitized (`sanitizeFilename`) and storage-key extensions
    must be alphanumeric, closing rename/traversal paths; an orphaned disk file
    on delete is logged.
  - Session teardown is ownership-explicit (`UserService.freeSession`), fixing
    the password-hash copy leak through the request arena; register no longer
    reports a DB error as 409 "email taken"; three more store/hash frees moved
    to their producing allocator (caught by the new E2E leak gate).
  - `resetPassword` is transactional (`UserStore.resetPasswordAtomic`): hash
    update + token clear commit together, with the shared password policy still
    enforced.
  - Task queue: `markDone`/`markFailedOrRetry` are status-guarded and return
    affected-row semantics; `retryTask`/`cancelTask`/purge return real counts;
    handlers return `anyerror!void`, so a failing `mail.send` payload retries
    instead of being recorded done or killing the dispatcher.
  - Cache accesses are mutex-serialized (the LRU manager is single-threaded);
    notification mark/delete/purge counts are real.
  - Production-shaped startup preflight is fail-closed (explicit JWT secret
    >=16 chars, no wildcard CORS); the server gains `max_connections` +
    `request_timeout_ms` caps with 503 over-limit; zent's runtime log sink is
    routed to `std.log`.
  - `/metrics` exports dispatcher processed/failed counters; `/system/info`
    reports a build-time version (`-Drelease`); added `lint-size`/`lint-fmt`
    build steps, `scripts/run_e2e.sh` (shutdown panic/leak gate),
    `scripts/check_file_size.sh` and `.dockerignore`.
  - Web: non-2xx envelopes are unwrapped into `ApiError`, so the server's
    message is shown instead of axios's generic 400 text.
- **Security hardening (assessment P0/P1)**:
  - **Refresh-token rotation + reuse detection**: refresh tokens are
    single-use; replaying an already-rotated token revokes the entire rotation
    family (new `family_id` / `rotated_at` columns). Refresh is also bound to
    the authenticating client (confidential clients must present the secret).
  - **OIDC signing key ring**: `ZASDOOR_OIDC_KEY_SECRETS` (comma-separated)
    adds historical keys that are published in JWKS and accepted for
    verification while the primary key signs, so tokens issued before a
    rotation keep verifying during the overlap window.
  - **Exact redirect matching**: `redirect_uri` and
    `post_logout_redirect_uri` are matched as exact JSON-array elements
    (substring matching was bypassable via a suffix domain).
  - **RP-initiated logout**: new `/oauth/end-session` endpoint (advertised in
    discovery) revokes the user's sessions via a token-version bump and
    redirects to a registered `post_logout_redirect_uri`.
  - ID tokens now carry **`at_hash`** bound to the access token.
  - `pkce_required` now defaults to **true** for new applications.
  - **Shared-storage login lockout**: failed-login state moved from an
    in-process hash map to a persisted `login_attempts` table (transactional
    increment), so lockouts are global across instances; stale rows are swept
    by a scheduled job.
  - **OIDC `address` / `phone` scopes**: `User` gains optional `phone` /
    `address`; `PUT /auth/profile` sets them (JSON-safe validation) and the
    ID token + userinfo emit `phone_number` / `address` when the scope is
    requested and a value exists. Discovery advertises both scopes.
  - CI gained a `ReleaseSafe` build and the E2E shutdown/leak gate.

### Security

- **Federated accounts cannot acquire a local password**: password reset now
  refuses `!federated` accounts (`FederatedAccount` -> HTTP 400) even with a
  previously minted token, and forgot-password no longer creates a reset token
  for them. The marker constant is defined once in the user domain.
- **IdP management is admin-only**: `GET/POST /mfa/idps` and
  `POST /mfa/idps/{id}/link` now require an admin user (403 otherwise); the
  public `start`/`callback` routes are unchanged.

### Verified

- `zig build`, `zig build test` (152/152) and `zig build -Doptimize=ReleaseSafe`
  pass on Zig 0.17.0; `zig fmt --check` and `scripts/run_e2e.sh` (boot ->
  probes -> admin/login/info -> graceful shutdown, no panic/leak) are green,
  with the web typecheck/vitest/rsbuild also passing.

## [0.4.0] - 2026-09-13

### Added

- **OIDC asymmetric signing + real JWKS**: ID/access tokens are now signed with
  **EdDSA (Ed25519)**; `/.well-known/jwks.json` serves the matching **public** JWK
  and discovery advertises the algorithm it actually uses. The signing key is
  derived deterministically from `ZASDOOR_JWT_SECRET` via HKDF-SHA256, so keys are
  stable across restarts with no new configuration. ES256 (P-256) primitives are
  in place for a follow-up.
- **OAuth user consent**: scopes must be granted before an authorization code is
  issued; an un-consented request returns `consent_required` with the requested
  scopes, and `consent_granted=true` records the grant.
- **Federated (social) login**: OIDC identity providers with a single-use,
  TTL-bounded anti-CSRF `state`, server-side authorization-code exchange,
  userinfo/id_token parsing, persisted identity links and just-in-time user
  provisioning (`POST /mfa/idps/{id}/start`, `GET /mfa/idps/{id}/callback`).
- **Password policy & account lockout**: a shared policy (min/max length, common-
  password denylist, identity checks) enforced on register/change/reset, plus
  per-account failed-login lockout that is checked before the DB lookup.
- **HTTP integration tests** for the IAM / OAuth / MFA / web3 / agent routes
  through Zigmodu's Testkit (no socket), plus identity-provider and OAuth unit
  tests. Backend suite grew from 58 to **79 tests**.
- `SECURITY.md`, a documentation index, an identity-provider management page, and
  a tag-triggered release workflow.

### Security

- Federated login no longer auto-links an existing local account when the provider
  does not assert `email_verified` — that was an account-takeover vector; such a
  callback now returns `409` and requires an explicit link while signed in.
- Federated users' `verified` flag now mirrors the provider's `email_verified`
  claim instead of being hardcoded true.
- Email lookup during federated provisioning is tenant-scoped, so a login can
  never link across tenant boundaries.
- Password denylist extended with `password123` and other common passwords.

### Fixed

- `/api/v1/health/ready` freed its readiness probe through the per-request
  connection arena while the rows were allocated by the store allocator; it now
  frees with the allocator that produced them.
- **Graceful shutdown no longer panics**: `main` joined the server thread twice
  (`defer server_handle.join()` plus an explicit join), so every SIGTERM/SIGINT
  logged the shutdown and then hit `reached unreachable code` in
  `std.Thread.join`. The join now happens exactly once.

### Changed

- **Adapt to zmodu v0.15.44 + zent v0.45.0** (path deps via
  `zig_ws/zmodu` and `zig_ws/zent`). The sibling checkouts were bumped
  past the previous baseline (zmodu v0.15.22 / zent v0.29.7) and the
  project rebuilt from a cleared `.zig-cache` + `.zig-global-cache`.
  `zig build` succeeds, all 79 unit tests pass (`zig build test`),
  (CI/Docker clone these exact pinned commits — see below),
  and the binary starts cleanly (DB migration, 17 modules, route
  registration, HTTP accept loop).

### Verified

- **zent v0.36 breaking points**: `migrateSchema` now runs under an
  advisory lock by default (`MigrateOptions.lock_timeout_ms` default
  10s, `0` disables) — zasdoor's `db.zig::StoreEnv.open` keeps the
  default; the single-process dev path is unaffected. `OutboxMessage`
  `claimed_at` column is opt-in (we don't use zent outbox — `TaskStore`
  has its own claim-based dispatcher with its own `requeueStale`,
  unchanged). `createAllTables` allocator argument — N/A, we use
  `migrateSchema`. Interceptor chain move semantics — N/A, no
  interceptors registered. UUID PK DDL fix and `StorageKey` — N/A,
  all PKs are `i64` and field names match column names. Migration
  checksum verification — fresh DBs are fine; existing `zasdoor.db`
  / `zenaipa.db` get an updated checksum on first re-migration.
- **zent v0.37 pool contract**: `Options.max_wait_ms` only matters
  when callers opt into a `ConnPool`. zasdoor uses
  `zent.codegen.client.makeClient(..., driver.asDriver())` with a
  directly-owned driver (`SQLiteDriver` / `PostgresDriver` allocated
  in `StoreEnv`), so the pool parking semantics don't change runtime
  behaviour here. `ConnPool.deinit` caller contract — N/A, no
  ConnPool.
- **zmodu surface area**: `jwtAuthWithSecurity` (the middleware
  `AppSecurity.jwtMiddleware` returns) still exists and still writes
  `user_id` / `tenant_id` attrs that `middleware/auth.zig` reads — no
  `sendErrorResponse` / `bindJson` / `setAttr` callsite changed.
  `http_middleware.cors`, `tracingMiddleware`, `RateLimiterRegistry`,
  `PageParams.parse`, `sendPaged`, `RequestUtil.getRealIp`,
  `Extract.toDtoList`, `HttpMetricsCollector`, `Server.initWithConfig`
  all still exported. `withName` / `builder(...)` not used here
  (legacy `Server` + `RouteGroup` setup preserved). The DO/DON'T
  table in zmodu AGENTS.md recommends `http.productionProfile()` /
  `PrometheusMetrics` / Auth Path A
  (`jwtAuthFromCatalogWithPermissions` + `permissionGateWith(.rbac)`)
  for new apps; this is a legacy application and the v0.14.x baseline
  is unchanged on purpose — left for a follow-up.

### Dependencies

- zmodu v0.15.37 (`HttpMetricsCollector` thread-safe counters,
  OOM-safe WS accept loop, linux shutdown-listener-before-close fix;
  `OutboxOps.requeueStale` example, `Preflight`, `productionProfile`,
  `PrometheusMetrics`, `JwksKeyRing`, `DistributedLock` available but
  not adopted by this app)
- zent v0.37.0 (v0.32.3 SQLite single-connection serialization,
  v0.33.0 `UseInterceptor` Create/BulkInsert coverage, v0.35.0 outbox
  claim-based dispatch, v0.36.0 migration lock + checksum, outbox
  `claimed_at`, BulkInsert chunking, `StorageKey`, `queryTargetsByValue`,
  MySQL TLS, UUID PK DDL fix, v0.37.0 pool `max_wait_ms` blocking waits
  + nested-preload N+1 fix)

## [0.3.0] - 2026-02-11

### Added

- **Project renamed to Zasdoor**(formerly Zenaipa): package, binaries,
  env prefix (`ZASDOOR_*`), web UI branding, and docs updated end-to-end.
- **IAM module**: organizations / projects / applications
  (OAuth2 clients with `client_id`/`client_secret`) / roles & assignments /
  sessions; admin HTTP API under `/api/v1/iam/*`.
- **Authz module**: generic `POST /api/v1/iam/authz/check` authorization endpoint.
- **OAuth2 / OIDC**: authorization code + PKCE (`plain`/`S256`),
  `client_credentials`, `refresh_token`; discovery, JWKS, userinfo,
  introspection, revocation.
- **MFA**: TOTP (HmacSHA1) enroll/verify, recovery codes, per-tenant policy.
- **Web3 / SIWE**: EIP-4361 message parsing, single-use nonce reservation,
  wallet↔user binding, JWT issuance for bound wallets.
- **Agent module**: machine identities with capability/scope allow-lists,
  per-period budget ledger (`budget_remaining` JWT claim), token verify endpoint.
- **Event store**: append-only domain-event persistence.
- Web frontend pages: IAM (organizations/projects/applications/roles),
  agents, MFA settings, web3 wallet binding.

### Changed

- Env var prefix `ZENAIPA_*` → `ZASDOOR_*`; binaries `zenaipa`/`zenaipa-admin`
  → `zasdoor`/`zasdoor-admin`; web package `zenaipa-web` → `zasdoor-web`.
- Backend test suite grown to 56 tests (IAM, OAuth PKCE, MFA TOTP,
  SIWE EIP-4361, agent budget ledger).

---
## [0.2.2] - 2026-08-11

### Fixed

- **Security**: `bumpTokenVersion` is now a single atomic
  `token_version = token_version + 1` UPDATE (no read-modify-write race);
  `changePassword` propagates `TokenInvalidationFailed` instead of silently
  swallowing it
- **Security**: `claimNext` checks affected rows — concurrent workers no
  longer execute the same task twice
- **Security**: `deleteSession` wrapped in a transaction with an owner check
  (fixes a pre-existing authorization bypass where a non-owner could wipe
  another user's session messages)
- **Security**: public registration is pinned to the default tenant
  (`X-Tenant-ID` header no longer selects a target tenant)
- **Security/leak**: JWT guard now reads only the `token_version` column
  (column projection) and drops the per-request arena free of gpa-owned rows
- **Performance**: Task table gains a `status + available_at` index
  (claimNext / listTasks hot path)

### Changed

- Persistence layer refactored onto `zent.crud_helpers`
  (`get/first/count/exists/latest/paginatedWithOptions`) — 7 modules, ~65
  lines of hand-rolled Query lifecycles removed
- zent v0.29.7 dynamic `[]sql.Predicate` Where support adopted: all
  optional-predicate lists (user/task/notify/file/audit/ai) now use
  `paginatedWithOptions` with sort whitelists
- Added `docs/development-guide.md` — secondary-development best practices
  (module skeleton, zent conventions, transactions, security, performance,
  testing pitfalls)

### Dependencies

- zmodu v0.15.22+ (sqlx Threaded-Io, HttpMetrics/AccessLogger thread-safety)
- zent v0.29.7 (dynamic Where slices, crud_helpers: latest/paginatedWithOptions/
  increment, Sum → f64, comptime quota fix)

## [0.2.1] - 2026-08-10

### Fixed

- zent v0.29.4 `QueryBuilder.Sum` now returns `f64` (numeric SUM parsed via
  text representation); `quotaForUser` converted with `@intFromFloat` and
  covered by a quota-aggregation test (was a dormant `@intCast(f64)` compile
  error on an unreferenced path)

### Dependencies

- zmodu v0.15.22 (sqlx Threaded-Io + HttpMetrics/AccessLogger thread-safety
  fixes, no API change)
- zent v0.29.4 (Sum → f64, Rows pool UAF fix, From-edge FK dedup)

## [0.2.0] - 2026-08-07

First tagged release — the full-stack admin framework with an agentic AI
assistant, streaming chat, governance and security hardening.

### Added

- **Full-stack admin framework** — task dispatcher (durable queue + mail.send),
  email templates + verification, files, notifications, cache, admin CLI
  (`zasdoor-admin create-admin`)
- **Multi-tenant isolation** — Tenant entity, JWT `aud` binding, row-level
  scoping
- **Audit & ops** — audit log with CSV export & retention, dashboard stats,
  email templates, per-IP login rate limiting, graceful shutdown
- **Agentic AI assistant** — admin-managed providers (AES-256-GCM encrypted
  keys), platform skills (user/task/audit/tenant search + `notify.send`),
  human approval queue for write actions, workflow orchestration, rolling 24h
  quota, 4-way concurrency bulkhead, provider health check
- **Streaming chat** — `chatStream` + `on_delta` (zmodu v0.15.16); SSE
  reasoning/delta/done feed with typing effect and JSON fallback
- **Run usage audit** — per-run tokens/steps/tool-call snapshot via
  `AgentMetrics.toStats()` (zmodu v0.15.17); actual model recorded
- **Resilience** — circuit breaker on provider calls (5-failure → 60s OPEN +
  half-open probe), fail-closed JWT, session revocation (JWT credential
  version)
- **Hardening** — file allow-list, error redaction, metrics IP ACL, audit
  retention, Docker, CI (backend + frontend), frontend tests + theme,
  toast notifications, DataTable skeleton loading, backup playbook

### Fixed

- Streaming tool schemas rejected by DeepSeek/OpenAI (HTTP 400 →
  `ProviderError`): upstream zmodu v0.15.18 `tools_json` brace fix; zasdoor
  consumes it via `SkillRegistry`
- zent `migrate.zig` comptime branch-quota overflow on 15+ table schemas
  (upstream `10ab9ce`); schemas now compile on zent v0.29.2+

### Dependencies

- zmodu v0.15.21 (HTTP, security, AI, resilience, Application lifecycle)
- zent v0.29.3 (ORM, schema-as-code, migrations)
