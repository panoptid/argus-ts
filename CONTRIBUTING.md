# Contributing

Thank you for helping to improve the PanoptID Argus TypeScript / Node.js SDK.

## Getting started

```bash
git clone https://github.com/panoptid/argus-ts.git
cd argus-ts
pnpm install
pnpm run typecheck
pnpm run build
pnpm test
```

The test suite requires no external network access and no credentials: tests run against
local `127.0.0.1` HTTP stub servers. CI runs on Node.js 20, 22, and 24.

## Rules of this codebase

**Zero runtime dependencies.** `package.json` must keep `"dependencies": {}` and only
`typescript` and `@types/node` in `devDependencies`. `tests/hygiene.test.ts` enforces
this invariant.

**Runtime compatibility.** All code must work on Node.js 20+ and Bun using built-in
`node:*` modules and native `fetch`.

**Behaviour.**

- Fail open on evaluations. Never throw from `evaluate*()` or `record*()`, never let a
  broken logger/normalizer/breaker store stall a request past its configured timeout.
- Never log or transmit raw phone numbers, account IDs, device IDs, secrets, or raw HTTP
  response bodies.
- Send only fields defined by the Argus API contract.

**Public repository hygiene.** `tests/hygiene.test.ts` checks every file:

- endpoints are `https://api.panoptid.online`, `*.example.com`, or loopback;
- IP addresses come from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`),
  RFC 3849 (`2001:db8::/32`), loopback, or `8.8.8.8` (for `argus-doctor`);
- phone numbers are synthetic (e.g. `+12025550100`);
- no real credentials, local home paths, private hosts, or real user data;
- all GitHub Actions `uses:` entries are pinned to full 40-character commit SHAs.

## Updating the phone prefix tables

`src/phone/dialCodeMap.ts` mirrors the authoritative country prefix tables shared across
Argus and all PanoptID SDKs. Do not edit individual entries by hand; update all tables
together and adjust the completeness counts in `tests/phone.test.ts`.

## Changing hashing or normalization rules

Argus accumulates history per hash. Any change that alters canonicalization or HMAC output
silently resets accumulated history and breaks cross-SDK parity. Such changes require a
major version bump across every PanoptID SDK and updated golden vectors.

## Pull requests

- Branch from `master`; never commit directly to `master`.
- Add or update tests with every behaviour change and update `CHANGELOG.md`.
- Keep one topic per pull request. Conventional commit prefixes (`feat:`, `fix:`, `docs:`,
  `chore:`) are appreciated.
- All CI checks must pass.

## Releasing

Set `version` in `package.json` and `VERSION` in `src/version.ts` (the release workflow
verifies that both match the tag), date the entry in `CHANGELOG.md`, merge to `master`,
and push the annotated tag `vX.Y.Z`. Pushing a `v*` tag triggers the **Publish to npm**
GitHub Actions workflow (`.github/workflows/release.yml`, which can also be started via
`workflow_dispatch`). Its `build` job typechecks, builds, tests, and packs the tarball
without publishing permissions. Its `publish` job, the only one granted `id-token: write`,
verifies that the tagged commit is on `master` and publishes to npmjs.com via npm Trusted
Publishing (OIDC + provenance, no static `NPM_TOKEN`). The Trusted Publisher policy leaves
the environment name empty, so the job must not declare one.
