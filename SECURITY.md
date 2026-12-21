# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 1.x | yes |

Security fixes are released as patch versions of the latest minor release.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately through GitHub: open the
[Security tab](https://github.com/panoptid/argus-ts/security) of this repository and
choose "Report a vulnerability". If that form is not available to you, open a public
issue that only asks for a private contact, without any detail of the problem.

Include, as far as you can:

- the SDK version and the Node.js or Bun version;
- what an attacker can do and what is needed to do it;
- a minimal reproduction.

Never include a real API key, HMAC secret, phone number or customer data. If a
credential was exposed, rotate it first.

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

Out of scope here: the Argus service itself and the PanoptID websites. Report those to
PanoptID through your usual support contact.

## Your part

- Keep the API key and the HMAC secret out of version control and out of logs.
- Generate the HMAC secret yourself, with at least 32 random bytes
  (`openssl rand -hex 32`), and never share it, not even with PanoptID.
- Pass the end user's real IP address, resolved through a trusted proxy, never an
  unvalidated client-supplied header.
- `eventId` and `idempotencyKey` are sent as-is (unless sanitized by SHA-256). Do not put
  personal data in them.
