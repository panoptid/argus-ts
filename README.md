# PanoptID Argus TypeScript / Node.js SDK

[![CI](https://github.com/panoptid/argus-ts/actions/workflows/ci.yml/badge.svg)](https://github.com/panoptid/argus-ts/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/%40panoptid%2Fargus.svg)](https://www.npmjs.com/package/@panoptid/argus)
[![Node.js 20+](https://img.shields.io/badge/node-20%2B-339933.svg)](package.json)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

The official zero-dependency TypeScript / Node.js 20+ & Bun client for **PanoptID Argus**,
a real-time antifraud API for OTP and login flows. Before you send an SMS code or accept a
login, you ask Argus; it answers `allow`, `challenge` or `block`. Afterwards you report what
happened (the code was verified, the login failed), and that feedback is what makes SMS
pumping and credential stuffing visible.

```text
your service                                Argus
   |  1. evaluateOtpSend({ ip, phone })      |
   |---------------------------------------->|   hashes only, never the phone number
   |        allow | challenge | block        |
   |<----------------------------------------|
   |  2. send the OTP (or not)               |
   |  3. recordOutcomeAsync(decisionId)      |
   |---------------------------------------->|
```

- **Zero runtime dependencies.** Built on native `fetch` and `node:crypto`, supporting
  Node.js 20+ and Bun with dual ESM + CommonJS exports and full TypeScript declarations.
- **Fails open, always.** A timeout, an outage, a hung custom transport, or a rejected key
  never stops your user: the decision is `allow`, and the cause is in `decision.failOpenReason`,
  `decision.error`, and the log.
- **Private by construction.** Phone numbers, account IDs, and device IDs are hashed with
  HMAC-SHA256 in your process. Argus receives only the hashes and a k-anonymous phone prefix
  that never exposes the last four digits.
- **Route-isolated circuit breakers.** Evaluations, outcome reports, and IP intelligence
  each have their own breaker, with optional shared async storage (e.g. distributed KV store)
  guarded by a 50 ms timeout race and 5 s cooldown.
- **Built-in adapters & CLI.** Zero-dependency typed helpers for Express, Fastify, and
  NestJS, plus `argus-doctor` to measure latencies and recommend timeouts on your host.

## Contents

- [Installation](#installation)
- [Quick start: OTP](#quick-start-otp)
- [Quick start: login](#quick-start-login)
- [Multi-country applications (`marketCountryIso`)](#multi-country-applications-marketcountryiso)
- [Additional context (`context`)](#additional-context-context)
- [IP intelligence & public lookup](#ip-intelligence--public-lookup)
- [Framework adapters (Express, Fastify, NestJS)](#framework-adapters-express-fastify-nestjs)
- [Configuration](#configuration)
- [Timeouts](#timeouts)
- [When Argus gives no answer](#when-argus-gives-no-answer)
- [Privacy and hashing](#privacy-and-hashing)
- [Phone numbers](#phone-numbers)
- [argus-doctor](#argus-doctor)
- [Testing your integration](#testing-your-integration)
- [Versioning, contributing, security, license](#versioning-contributing-security-license)

## Installation

```bash
npm install @panoptid/argus
# or
pnpm add @panoptid/argus
```

You need an API key from PanoptID and an HMAC secret that you generate yourself and keep:

```bash
openssl rand -hex 32
```

## Quick start: OTP

Create one client per process and share it. It owns the route circuit breakers and the
bounded asynchronous outcome queue.

```ts
import { ArgusClient, Channels, OutcomeTypes } from '@panoptid/argus';

const argus = new ArgusClient({
  apiKey: process.env.ARGUS_API_KEY ?? '',
  hmacSecret: process.env.ARGUS_HMAC_SECRET ?? '',
  defaultCountryIso: 'ID', // optional: reads 0812... as +62812...
});
```

Ask before you send the code:

```ts
const decision = await argus.evaluateOtpSend({
  ip: clientIp, // the end user's address, without a port
  phone,        // normalized and hashed locally, never sent in clear
  deviceId,     // optional, hashed locally, never sent in clear
  channel: Channels.Sms,
});

if (decision.isBlocked()) {
  return res.status(429).json({ error: 'Please try again later.' });
}
if (decision.isChallenged()) {
  // Ask for a CAPTCHA or step-up check first, then send the code.
}

// Send the OTP and store decision.decisionId next to it.
```

`channel` accepts any of the well-known OTP delivery channels in `Channels` (`Sms`,
`WhatsApp`, `Telegram`, `Viber`, `Voice`, `FlashCall`, `Push`, `Rcs`, `Email`, `Line`,
`Zalo`, `WeChat`, `KakaoTalk`) or any custom lowercase channel slug matching
`^[a-z][a-z0-9_-]{1,31}$` (2–32 chars, e.g. `'vk'`, `'telegram-gateway'`,
`'whatsapp_business'`). Surrounding whitespace is trimmed and ASCII uppercase letters are
normalized to lowercase; invalid values are omitted fail-open with a rate-limited warning.
Non-legacy channels (anything other than `sms`, `whatsapp`, `voice`, `email`) require
Argus engine `>= v3.1.1`; older engine versions reject them with HTTP `422` and the SDK
fails open (`http_422`), leaving protection off for those requests.

Report what happened. The share of codes that get verified is the strongest signal against
SMS pumping, so report **every** successful verification:

```ts
argus.recordOutcomeAsync({
  decisionId: storedDecisionId,
  type: OutcomeTypes.OtpVerify,
});
```

`recordOutcomeAsync` returns immediately (`boolean` indicating whether it was queued).
Pending reports are bounded by `maxAsyncOutcomes` (default `256`) and delivered with up to
16 concurrent HTTP requests. A report that fails with a transport error is retried once
after 250 ms while the `events` circuit breaker is closed; Argus deduplicates it. Reports
that are lost anyway are logged at `warn` level (rate-limited to once every 10 seconds)
and counted in `argus.droppedOutcomes`. Drain in-flight reports before exiting (if
`shutdown(timeoutMs)` times out with no other active drain, remaining queued reports are
discarded into `droppedOutcomes` and retry timers are unref'd so the process can exit
promptly):

```ts
process.once('SIGTERM', async () => {
  await argus.shutdown(5_000);
  process.exit(0);
});
```

In a background job or script, use the synchronous methods: `recordOtpVerify`,
`recordOtpSendFailed`, `recordLoginSucceeded`, `recordLoginFailed`,
`recordFraudConfirmed`, `recordFalsePositive`, or `recordOutcome`. All of them accept the
empty `decisionId` of a fail-open decision and skip it cleanly.

Set `idempotencyKey` on `EvaluateInput` if your own endpoint may be retried: for 60
seconds Argus answers a repeated key with the same decision when the payload matches.
Reuse a key **only** for network retries of the exact same attempt — generate a fresh key
for every new user click, resend, or delivery-channel cascade step (reusing a key with
different attributes returns HTTP `409 Conflict` and fails open).

> **Pass the end user's IP address, without a port.** Behind a load balancer, the socket
> peer address is the balancer's IP. Resolve the user IP from a header that your own proxy
> sets and strips from clients. Addresses with ports or zones are refused with
> `failOpenReason: 'invalid_ip'`.

## Quick start: login

```ts
const ja4 = req.headers['x-ja4'];

const decision = await argus.evaluateLoginAttempt({
  ip: clientIp,
  accountId: login, // hashed locally, never sent
  ...(typeof ja4 === 'string' ? { ja4 } : {}), // optional edge TLS fingerprint
});

if (decision.isBlocked()) {
  return res.status(429).json({ error: 'Please try again later.' });
}

if (await verifyPassword(login, password)) {
  argus.recordOutcomeAsync({
    decisionId: decision.decisionId,
    type: OutcomeTypes.LoginSucceeded,
  });
} else {
  argus.recordOutcomeAsync({
    decisionId: decision.decisionId,
    type: OutcomeTypes.LoginFailed,
  });
}
```

When you learn the truth later, report analyst feedback with `recordFraudConfirmed` or
`recordFalsePositive`.

## Multi-country applications (`marketCountryIso`)

For multi-country applications serving several markets under one API key, set
`marketCountryIso` (ASCII ISO 3166-1 alpha-2, e.g. `'ID'`, `'KZ'`) to report the business
market or flow separately from the destination phone country:

```ts
const decision = await argus.evaluateOtpSend({
  ip: clientIp,
  phone: '+4915123456789',
  channel: Channels.Sms,
  marketCountryIso: 'ID', // strictly opt-in business market/flow
});
```

`marketCountryIso` is strictly opt-in and is **never** derived from `defaultCountryIso` or
`phone`. Invalid formats emit a rate-limited warning and are omitted from the request.
Setting `market_country_iso` requires Argus engine `>= v3.1.0`; older engines reject
unknown fields with HTTP 422 and the client fails open (`http_422`), so upgrade the engine
before setting it.

## Additional context (`context`)

For additional universal client dimensions (for example `brand`, `locale`, `flow`, or
`platform`), pass a plain object in `context` (requires Argus engine `>= v3.2.0`):

```ts
const decision = await argus.evaluateOtpSend({
  ip: clientIp,
  phone: '+4915123456789',
  channel: Channels.Sms,
  context: { brand: 'acme', locale: 'en-us', flow: 'signup' },
});
```

Up to 16 lowercase key/value pairs are sent under `attributes.context`. Keys and values
are ASCII-trimmed and ASCII-lowercased locally; invalid, sensitive, or PII-like entries
(or `Map` instances) are omitted fail-open without logging key names.

## IP intelligence & public lookup

`netIntel` and `lookup` throw an `ArgusError` on error (invalid IP, disabled client, HTTP
or transport failure):

```ts
const intel = await argus.netIntel('203.0.113.42');
if (intel.netType?.kind === 'hosting') {
  // Data centre address, unusual for a residential user
}
```

`lookup` reads the public geolocation record. It sends no API key and never consults or
opens any circuit breaker:

```ts
import { ArgusError } from '@panoptid/argus';

try {
  const geo = await argus.lookup('198.51.100.10', { locale: 'de' });
  console.log(geo.country?.name, geo.city?.name);
} catch (err) {
  if (err instanceof ArgusError && err.code === 'NOT_FOUND') {
    // Address has no geolocation record
  }
}
```

## Framework adapters (Express, Fastify, NestJS)

All adapters are zero-dependency subpath exports with structural types. Both
`createArgusMiddleware` (Express) and `createArgusPreHandler` (Fastify) also accept
optional `logger` and `onExtractError` options to observe redacted `extractInput`
failures while preserving fail-open behavior (rate-limited `error`-level diagnostics fall
back to the client logger by default).

> **Proxy header trust (`trustedHeader`):** `extractExpressClientIp` and
> `extractFastifyClientIp` accept an optional `trustedHeader` **strictly for single-value
> headers overwritten by your reverse proxy** (`cf-connecting-ip`, `fly-client-ip`, or a
> single-value `x-real-ip`). Comma-separated or duplicated headers (such as multi-hop
> `X-Forwarded-For`) are rejected and fall back to `req.ip` / `request.ip` so a
> client-spoofed left-most value is never trusted. For multi-hop `X-Forwarded-For`,
> configure Express `app.set('trust proxy', ...)` or Fastify `trustProxy` and rely on
> `req.ip` / `request.ip`.

### Express (`@panoptid/argus/adapters/express`)

```ts
import express from 'express';
import { ArgusClient, Channels, EventTypes, type Decision } from '@panoptid/argus';
import {
  createArgusMiddleware,
  extractExpressClientIp,
} from '@panoptid/argus/adapters/express';

const app = express();
app.use(express.json());
const argus = new ArgusClient({
  apiKey: process.env.ARGUS_API_KEY ?? '',
  hmacSecret: process.env.ARGUS_HMAC_SECRET ?? '',
});

app.post(
  '/otp/send',
  createArgusMiddleware(argus, {
    eventType: EventTypes.OtpSend,
    extractInput: (req) => {
      const phone = (req.body as { phone?: string } | undefined)?.phone;
      return {
        ip: extractExpressClientIp(req),
        ...(phone !== undefined ? { phone } : {}),
        channel: Channels.Sms,
      };
    },
  }),
  (req, res) => {
    const decision = res.locals.argusDecision as Decision | undefined;
    res.json({ ok: true, decisionId: decision?.decisionId });
  },
);
```

### Fastify (`@panoptid/argus/adapters/fastify`)

Augment `FastifyRequest` once in your application types so `request.argusDecision` is
typed in route handlers:

```ts
import Fastify from 'fastify';
import { ArgusClient, Channels, type Decision } from '@panoptid/argus';
import {
  createArgusPreHandler,
  extractFastifyClientIp,
  registerArgusShutdownHook,
} from '@panoptid/argus/adapters/fastify';

declare module 'fastify' {
  interface FastifyRequest {
    argusDecision?: Decision;
  }
}

const fastify = Fastify();
const argus = new ArgusClient({
  apiKey: process.env.ARGUS_API_KEY ?? '',
  hmacSecret: process.env.ARGUS_HMAC_SECRET ?? '',
});

registerArgusShutdownHook(fastify, argus);

const argusPreHandler = createArgusPreHandler(argus, {
  extractInput: (request) => {
    const phone = (request.body as { phone?: string } | undefined)?.phone;
    return {
      ip: extractFastifyClientIp(request),
      ...(phone !== undefined ? { phone } : {}),
      channel: Channels.Sms,
    };
  },
});

fastify.post('/otp/send', { preHandler: argusPreHandler }, async (request) => {
  return { ok: true, decisionId: request.argusDecision?.decisionId };
});
```

### NestJS (`@panoptid/argus/adapters/nestjs`)

`ArgusService` implements `onModuleDestroy()` and calls `client.shutdown()` automatically
when the NestJS application stops:

```ts
import { Module } from '@nestjs/common';
import { ArgusService, createArgusProvider } from '@panoptid/argus/adapters/nestjs';

@Module({
  providers: [
    createArgusProvider({
      apiKey: process.env.ARGUS_API_KEY ?? '',
      hmacSecret: process.env.ARGUS_HMAC_SECRET ?? '',
      defaultCountryIso: 'ID',
    }),
  ],
  exports: [ArgusService],
})
export class ArgusModule {}
```

## Configuration

Only `apiKey` and `hmacSecret` are required unless `disabled: true`. You can also build a
config object from `ARGUS_*` environment variables via `configFromEnv()`.

| Field | Default | Meaning |
|---|---|---|
| `baseUrl` | `https://api.panoptid.online` | HTTPS only; `http://` accepted only for `localhost`, `127.0.0.1`, `[::1]` |
| `apiKey` | | Bearer token of your application |
| `hmacSecret` | | Keys local HMAC-SHA256 hashing of identifiers, used byte for byte |
| `hmacKeyVersion` | `'v1'` | Secret version label (`v1`, `v2`, ...) |
| `defaultCountryIso` | `undefined` | Country of phone numbers typed in national format |
| `phonePrefixDigits` | `5` | Digits of `phone_prefix`, clamped `2..7` (never exposes last 4 digits) |
| `connectTimeoutMs` | `300` | Reserved cross-SDK compatibility option (`20..10000`, `<= evalTimeoutMs`); `fetch` enforces total deadlines via `evalTimeoutMs` / `eventsTimeoutMs` / `netIntelTimeoutMs` |
| `evalTimeoutMs` | `500` | Whole evaluation timeout in ms (`20..10000`) |
| `eventsTimeoutMs` | `1000` | Whole outcome report timeout in ms (`20..10000`) |
| `netIntelTimeoutMs` | `1000` | `netIntel` / `lookup` timeout in ms (`20..10000`) |
| `breakerFailureThreshold` | `5` | Consecutive transport / 5xx failures that open a route breaker |
| `breakerOpenDurationMs` | `15000` | Open duration before half-open probe (`1000..3600000`) |
| `breakerMisconfigurationThreshold` | `2` | Consecutive 401/403/404 responses that open a route breaker |
| `breakerMaxRetryAfterMs` | `30000` | Cap on HTTP 429 `Retry-After` pause (`1000..300000`) |
| `idempotencyKeyPrefix` | `''` | Prefix for `Idempotency-Key` (`^[A-Za-z0-9._:-]{0,64}$`) |
| `maxAsyncOutcomes` | `256` | Bounded queue for `recordOutcomeAsync` (up to 16 concurrent HTTP deliveries) |
| `disabled` | `false` | Fail open immediately without network access or credential validation |

Second-argument `ArgusClientOptions`:

| Option | Default |
|---|---|
| `fetch` | `globalThis.fetch` |
| `logger` | `error`-only `console.error` sink (secrets & phone runs always redacted) |
| `breakerStore` | In-process `MemoryBreakerStore` |
| `phoneNormalizer` | `DefaultPhoneNormalizer` |
| `clock` | System clock (`Date.now`) |

## Timeouts

Node.js and Bun `fetch` enforce a single total request deadline per call (`evalTimeoutMs`,
`eventsTimeoutMs`, and `netIntelTimeoutMs`). `connectTimeoutMs` is kept as a reserved
cross-SDK compatibility option. `eventsTimeoutMs` follows `argus-doctor`'s
`max(1000, 2 * evalTimeoutMs)` floor so asynchronous outcome reports do not time out under
brief bursts.

| Round trip to Argus | `evalTimeoutMs` | `eventsTimeoutMs` |
|---|---|---|
| under 10 ms | `150` | `1000` |
| 10 to 70 ms (defaults) | `500` | `1000` |
| 70 to 150 ms | `600` | `1200` |
| 150 to 210 ms (pooled / keep-alive) | `600` | `1200` |
| 150 to 210 ms (cold connections) | `1000` | `2000` |

Do not guess: run [`argus-doctor`](#argus-doctor) on the production host.

## When Argus gives no answer

`evaluateOtpSend`, `evaluateLoginAttempt`, and `evaluate` never reject. On any failure,
`decision.isAllowed()` is `true`, `decision.failOpen` is `true`, `decision.failOpenReason`
is a stable metric label, and `decision.error` is an `ArgusError`.

| `failOpenReason` | Cause | Log level | Circuit breaker |
|---|---|---|---|
| `transport_error` | Timeout, connection, redirect refusal, or TLS failure | `warn` | counts as a failure |
| `http_503` and other 5xx | Argus service error | `warn` | counts as a failure |
| `http_301` and other 3xx | Redirect refused, check `baseUrl` | `warn` | counts as a failure |
| `invalid_response` | Non-contract response or >1 MiB body | `warn` | counts as a failure |
| `rate_limited` | HTTP 429 | `warn` | opens for `Retry-After` (`1s..breakerMaxRetryAfterMs`) |
| `http_401`, `http_403`, `http_404` | Wrong API key or `baseUrl` | **`error`**, every time | opens after `breakerMisconfigurationThreshold` in a row |
| `http_422` and other 4xx | Request rejected (e.g. clock skew) | `error` | resets failure streak and closes a half-open probe (endpoint is reachable; ignored while open) |
| `breaker_open` | Skipped while breaker is open | `warn`, once per period | |
| `canceled` | Caller `AbortSignal` ended first | `debug` or `warn` | no effect |
| `invalid_ip`, `invalid_event_type` | Nothing was sent | `warn` | no effect |
| `disabled` | `config.disabled === true` | none | |
| `internal_error` | Unexpected internal error | `error` | no effect |

Evaluations (`evaluate`), outcome reports (`events`), and IP intelligence (`netintel`)
each have their own route circuit breaker namespaced by the first 24 hex characters of
`SHA-256(baseUrl + "\n" + apiKey)`. `lookup()` never consults or opens any breaker.

### Sharing the breaker across processes (`BreakerStore`)

Implement the async `BreakerStore` interface (`load`, `addFailure`, `clearFailures`, `open`)
against a shared cache (e.g. distributed KV store) and pass it via
`new ArgusClient(config, { breakerStore })`.
Every store operation is raced against a **50 ms** hard timeout; on error or hang the SDK
cools down the shared store for **5 seconds** and falls back to its local in-memory
breaker so evaluations are never delayed. Open periods read from a store are capped at
**1 hour**.

## Privacy and hashing

Phone numbers, account IDs, and device IDs never leave your process.

```text
v1:hex(HMAC-SHA256(secret, "phone:"   + strict E.164))
v1:hex(HMAC-SHA256(secret, "account:" + trimmed, ASCII A-Z lowercased))
v1:hex(HMAC-SHA256(secret, "device:"  + trimmed, case preserved))
```

Trimming removes ONLY ` \t\n\r\0\v` (space, tab, LF, CR, NUL, VT) so hashes match every
other PanoptID SDK byte for byte.

Published golden vectors (secret: `argus-example-hmac-secret-change-me`, version: `v1`):

| Kind | Input | Hash |
|---|---|---|
| phone | `+12025550100` | `v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5` |
| account | `user_42@example.com` | `v1:cd271772dee1fafb508a3abb967eae72dd6d4171d15cb573327a8a9849e5280a` |
| device | `dev-9f8e7d6c` | `v1:7dec0f52d9b95fb4ad69a735d617dea3776e6d5cb8b82d688014668d2cc80649` |

`new EntityHasher(secret, 'v1')` exposes the exact same hasher for standalone pipelines.

Logs mask configured `apiKey`, `hmacSecret`, `Bearer` tokens, `arg_*` tokens, and 8+
digit phone-like runs, and never log HTTP response bodies.

## Phone numbers

`DefaultPhoneNormalizer` includes all 310 authoritative E.164 country prefix mappings, 65
national trunk rules, 29 fixed-length national numbering rules, and 9 non-ASCII digit
scripts (Arabic, Persian, Devanagari, Bengali, Thai, Lao, Myanmar, Khmer, and full-width).

- When a country hint (`phoneCountryIso ?? defaultCountryIso`) is known, foreign calling
  codes are never guessed.
- `phone_country_iso` derived from the E.164 prefix always takes precedence over a
  caller-supplied `phoneCountryIso` fallback.
- `phone_prefix` is clamped to `2..7` digits and always hides at least the last 4 digits.

## `argus-doctor`

Run preflight checks on the host that will run your service:

```bash
export ARGUS_API_KEY=...
npx --package=@panoptid/argus argus-doctor
```

Local-only offline verification (e.g. in CI):

```bash
npx --yes --package=@panoptid/argus argus-doctor --no-network --json
```

| Option | Environment | Meaning |
|---|---|---|
| `--base-url <url>` | `ARGUS_BASE_URL` | Endpoint, default `https://api.panoptid.online` |
| `--api-key <key>` | `ARGUS_API_KEY` | API key (prefer environment variable) |
| `--samples <n>` | | Measured requests per connection mode (`3..100`, default `20`) |
| `--no-network` | | Run local runtime, HMAC vector, and config checks only |
| `--json` | | Print structured JSON report (canonical cross-SDK schema v2) |
| `--version` | | Print version and exit |
| `--help`, `-h` | | Print usage and exit |

`--json` emits the canonical cross-SDK schema v2 (`schema_version: 2`, `sdk: "argus-ts"`,
`version`, `base_url`, `ok`, `checks`, plus `latency_ms` and `recommended_timeouts_ms`
when network checks run).

Exit codes: `0` OK, `1` one or more checks failed, `2` CLI usage error.

## Testing your integration

Use `{ disabled: true }` for offline unit tests where every evaluation returns `allow`
with `failOpenReason: 'disabled'`. To test `challenge` or `block` verdicts, inject a
custom `fetch` option or point `baseUrl` at a local `http://127.0.0.1` test server:

```ts
const argus = new ArgusClient(
  { baseUrl: 'http://127.0.0.1:8080', apiKey: 'test', hmacSecret: 'test' },
  {
    fetch: async () =>
      new Response(
        JSON.stringify({
          decision_id: '019b8a14-c210-7d3e-8b1a-4f9e2c1108ab',
          decision: 'block',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
  },
);
```

## Versioning, contributing, security, license

This package follows [Semantic Versioning](https://semver.org/); changes are listed in
[CHANGELOG.md](CHANGELOG.md). See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull
request and [SECURITY.md](SECURITY.md) to report a vulnerability. Released under the
[MIT License](LICENSE).
