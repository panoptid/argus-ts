# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 2.x | yes |
| 1.x | no |

Security fixes are released as patch versions of the latest minor release.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, report them privately using one of the following channels:

1. **GitHub Security Advisories (preferred):** Open a private vulnerability report directly on the
   [Security tab](https://github.com/panoptid/argus-ts/security) of this repository
   (**Security → Advisories → Report a vulnerability**).
2. **Email:** Send the report to [security@panoptid.online](mailto:security@panoptid.online).
   This address is reserved for vulnerability reports.

This repository follows the organization-wide
[PanoptID Security Policy](https://github.com/panoptid/.github/blob/main/SECURITY.md).
Please do not submit security reports through the pilot request form on panoptid.online.

### What to include

- the SDK version and the Node.js or Bun version (or commit SHA);
- steps to reproduce or a minimal proof of concept;
- potential security or privacy impact (e.g., PII exposure, secret leakage, bypass, DoS).

Never include a real API key, HMAC secret, phone number, or customer data. If a
credential was exposed, rotate it first.

### Response expectations

- Acknowledgement within **48 hours**
- Coordinated disclosure once a fix and release are available

## Scope

In scope: this package, meaning the client, adapters, and the `argus-doctor` CLI. Examples
of what we want to hear about:

- a way to make the SDK send or log a phone number, an account ID, a device ID, the
  HMAC secret, or the API key;
- request smuggling, header injection, or server-side request forgery through any
  value a caller may pass;
- a way to make the SDK follow a redirect, or send the API key to a host other than
  the configured endpoint;
- a way to make an evaluation reject or block beyond its configured timeout, turning an
  Argus outage into an outage of the calling application.

Out of scope here: the Argus service itself and the PanoptID websites. Report
vulnerabilities in those privately to [security@panoptid.online](mailto:security@panoptid.online)
as described in [panoptid/.github/SECURITY.md](https://github.com/panoptid/.github/blob/main/SECURITY.md).

## Your part

- Keep the API key and the HMAC secret out of version control and out of logs.
- Generate the HMAC secret yourself, with at least 32 random bytes
  (`openssl rand -hex 32`), and never share it, not even with PanoptID.
- Pass the end user's real IP address, resolved through a trusted proxy, never an
  unvalidated client-supplied header.
- `eventId` and `idempotencyKey` are sent as-is (unless sanitized by SHA-256). Do not put
  personal data in them.
