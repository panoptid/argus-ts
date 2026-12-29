# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.1] - 2026-12-30

### Changed

- Widened log and error redaction to strip full ANSI/VT escape sequences (7-bit/8-bit CSI,
  OSC, DCS/SOS/PM/APC, and 2-byte Fe escapes) in linear time before secret/token/phone
  matching (so secrets, tokens, and phone numbers split by ANSI color codes are masked),
  along with formatted phone numbers (including dot-separated `+`-prefixed numbers while
  keeping bare IPv4/IPv6 addresses, UUIDs, versioned entity hashes, and ISO dates/datetimes
  intact), underscore-adjacent `arg_*` tokens, C1 and Unicode format (`Cf`) control
  characters, and finite numeric log context values with magnitude `>= 1e7`.
- Updated `argus-doctor` to record HTTP status codes on probe samples and emit
  `network: warn` (reporting the last HTTP status) instead of `network: ok` when no probe
  returns `2xx` or `401`.
- Updated `SECURITY.md` supported versions table for `2.x` (with a repository hygiene test
  verifying alignment with `package.json`), aligned the `README.md` timeout table with
  `argus-doctor`'s `max(1000, 2 * evalTimeoutMs)` events floor, and clarified other-4xx
  circuit-breaker behavior in `README.md`.

### Fixed

- Ignored in-flight HTTP successes arriving while a route circuit breaker is actively open
  (locally or in a shared `BreakerStore`, for both regular and half-open probe permits) so
  stale responses cannot clear failure streaks or bypass half-open probing.
- Bounded post-response shared `BreakerStore` waits to the remaining call timeout budget
  (`evalTimeoutMs` / `eventsTimeoutMs` / `netIntelTimeoutMs`) so a slow shared store cannot
  push recovery or failure calls past the configured timeout while still completing writes
  in the background without falsely cooling down healthy stores.
- Updated `README.md` `argus-doctor` examples to use the scoped
  `npx --package=@panoptid/argus argus-doctor` invocation (with `--yes` in the CI example)
  and added a repository hygiene guard preventing unscoped `npx` invocations.

## [2.0.0] - 2026-12-29

### Changed

- **Breaking (`argus-doctor --json` CLI output):** Standardized `argus-doctor --json` to the
  canonical cross-SDK JSON schema v2 (`schema_version: 2`, `sdk: "argus-ts"`, `version`,
  `base_url`, `ok`, `checks`, and optional `latency_ms` / `recommended_timeouts_ms` with
  snake_case keys, omitted under `--no-network`). Within `latency_ms`, `keep_alive_p95` is
  optional across PanoptID SDKs (populated by `argus-ts` when pooled network checks run).
  Programmatic `runDoctor()` keeps the camelCase `DoctorReport` type, with internal
  `toDoctorJsonReport()` and `formatDoctorJson()` formatting helpers for CLI output.
- Aligned `SECURITY.md` with organization-wide private vulnerability reporting
  (`security@panoptid.online`, GitHub Security Advisories, 48-hour acknowledgement SLA, no
  public-issue fallback, and links to the organization-wide `panoptid/.github` security policy).
- Normalized `ArgusError.cause` chains to redacted plain `Error` instances (stripping
  arbitrary enumerable properties while preserving safe uppercase system error `code` values
  such as `ECONNREFUSED`).

### Fixed

- Cached clamped `remoteOpenUntil` timestamps from shared `BreakerStore` entries in the local
  breaker and matched the pinned raw timestamp first so corrupt far-future open timestamps
  cannot slide 1 hour forward, re-open during their final hour, or spam store reads / warning
  logs.
- Counted short caller-wait timeouts (`< 50 ms`) toward `SharedBreakerStore` cooldown and
  prevented late store resolutions from clearing active cooldowns.
- Propagated `AbortSignal` into response body reads, rejected oversized `Content-Length`
  headers early, raced the `arrayBuffer()` fallback against abort/timeout, and triggered
  non-blocking `response.body` / `reader` cancellation across abort, timeout, and size-cap
  paths so cloned/teed streams still fail fast.
- Redacted `ArgusError.cause` chains (including multi-line secrets in stack headers, non-string
  `name`/`message`, and hostile throwing getters/proxies) and RFC 9457 `ArgusError.problem`
  string fields through the client redactor before attaching, and added redacting `toJSON()`
  and `util.inspect.custom` serializers.
- Hardened `argus-doctor`: caught invalid `ArgusClient` config errors (such as spaced API keys)
  as structured `config` check failures, enforced a total request deadline timer per probe,
  hardened `redactUrl` against C1 controls, Unicode Bidi overrides, and `arg_*` tokens (including
  in accepted `base_url` outputs), and sanitized CLI stderr errors without echoing values after `=`.
- Hardened Express and Fastify adapters: logged rate-limited redacted `error`-level diagnostics
  (visible even with the default client logger) and exposed redacted `extractInput` errors via
  optional `logger` / `onExtractError` while preserving fail-open, added a single-call `next`
  guard catching synchronous `next()` throws in Express, and wrapped `getOutcome()` in
  `try/catch` across both finish-listener and fallback paths.
- Validated non-empty UUIDv7 `decisionId` synchronously in `recordOutcomeAsync` before
  consuming queue slots, capped concurrent in-flight outcome fetches independently of
  `maxAsyncOutcomes` (max 16 concurrent HTTP deliveries), and dropped undelivered queued
  outcomes while `unref()`'ing pending retry timers when `shutdown(timeoutMs)` times out so
  processes exit promptly.

## [1.1.0] - 2026-12-22

### Added

- `EvaluateInput.context` (`Readonly<Record<string, string>>`) for optional universal
  lowercase client dimensions (`attributes.context`, max 16 pairs). Uses null-prototype
  deduplication, UTF-16 code-unit sorting, ASCII trim/lowercase, local PII/secret scrubbing
  without logging key names, and warns when a `Map` is passed instead of a plain object.
  Requires Argus engine `>= v3.2.0`.
- GitHub Actions npm Trusted Publishing (OIDC + provenance) workflow (`.github/workflows/release.yml`)
  that verifies tag/`package.json`/`src/version.ts` alignment, confirms the tagged commit is on `master`,
  and publishes the pre-built tarball without long-lived npm tokens.
- CI job (`framework-types`) and `scripts/check-framework-types.mjs` that extract the verbatim
  Express, Fastify, and NestJS README snippets and typecheck them against real framework packages
  under both `--strict` and `--strict --exactOptionalPropertyTypes` (`node10` and `nodenext`).

### Fixed

- Normalized `package.json` `repository.url` (`git+https://github.com/panoptid/argus-ts.git`) and
  `bin.argus-doctor` path via `npm pkg fix` to silence npm 11 pack/publish warnings and align with
  provenance verification.

## [1.0.0] - 2026-12-21

First public release of `@panoptid/argus`.

### Added

- Zero-dependency `ArgusClient` for Node.js 20+ and Bun with dual ESM + CommonJS exports
  and full TypeScript declarations covering `POST /v1/evaluate`, `POST /v1/events`,
  `GET /v1/netintel/{ip}`, and `GET /lookup/{ip}`.
- Strictly opt-in `EvaluateInput.marketCountryIso` (ASCII `^[A-Z]{2}$`, never derived
  from `defaultCountryIso` or phone; rate-limited warning and omitted on invalid format;
  requires Argus engine `>= v3.1.0`).
- Open OTP delivery channel contract: 13 well-known `Channels` constants (`KnownChannel`:
  `sms`, `whatsapp`, `telegram`, `viber`, `voice`, `flashcall`, `push`, `rcs`, `email`,
  `line`, `zalo`, `wechat`, `kakaotalk`) plus any custom channel slug matching
  `^[a-z][a-z0-9_-]{1,31}$` (normalized and fail-open omitted when invalid; non-legacy
  channels require Argus engine `>= v3.1.1`, otherwise older engines return HTTP `422`
  and fail open with `http_422`).
- Fail-open evaluation contract with hard deadline `Promise.race` + `AbortController`
  enforcement, `redirect: 'error'` refusal, 1 MiB response size cap, and stable
  `failOpenReason` metric labels.
- Local HMAC-SHA256 `EntityHasher` with cross-SDK trimming (` \t\n\r\0\v`), ASCII-only
  account lowercasing, strict E.164 phone validation, and verified golden vectors.
- Complete dependency-free phone normalization (`DefaultPhoneNormalizer` + `DialCodeMap`)
  with all 310 prefix mappings, 65 country trunk rules, 29 fixed-length national rules,
  9 non-ASCII digit scripts, never-guess-foreign semantics, and 4-trailing-digit hiding
  in `safePhonePrefix`.
- Route-isolated circuit breakers (`evaluate`, `events`, `netintel`) namespaced by
  `SHA-256(baseUrl + "\n" + apiKey)[:24]`, async `BreakerStore` with 50 ms timeout race
  and 5 s store-down cooldown, `breakerMisconfigurationThreshold`, capped `429 Retry-After`,
  1-hour store-read open cap, and breaker independence for `lookup()`.
- Bounded `recordOutcomeAsync` queue (default 256) with single 250 ms transport retry
  while the `events` breaker is closed, serialized rate-limited drop logging, and
  graceful `shutdown(timeoutMs)`.
- Zero-PII redacting logger (`apiKey`, `hmacSecret`, `Bearer` tokens, `arg_*` tokens,
  and 8+ digit runs; never logs HTTP response bodies).
- Zero-dependency subpath adapters for Express (`@panoptid/argus/adapters/express`),
  Fastify (`@panoptid/argus/adapters/fastify`), and NestJS (`@panoptid/argus/adapters/nestjs`
  with `onModuleDestroy()` draining `client.shutdown()`).
- `argus-doctor` CLI for runtime, HMAC golden vector, config, cold/keep-alive latency,
  timeout recommendations, `/v1/netintel/8.8.8.8` API key check, and clock skew checks
  with `--no-network` and `--json` support.

[Unreleased]: https://github.com/panoptid/argus-ts/compare/v2.0.1...HEAD
[2.0.1]: https://github.com/panoptid/argus-ts/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/panoptid/argus-ts/compare/v1.1.0...v2.0.0
[1.1.0]: https://github.com/panoptid/argus-ts/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/panoptid/argus-ts/releases/tag/v1.0.0
