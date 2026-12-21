import assert from 'node:assert/strict';
import test from 'node:test';
import { inspect } from 'node:util';
import {
  ArgusClient,
  DEFAULT_BASE_URL,
  DEFAULT_BREAKER_FAILURE_THRESHOLD,
  DEFAULT_BREAKER_MAX_RETRY_AFTER_MS,
  DEFAULT_BREAKER_MISCONFIGURATION_THRESHOLD,
  DEFAULT_BREAKER_OPEN_DURATION_MS,
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_EVAL_TIMEOUT_MS,
  DEFAULT_EVENTS_TIMEOUT_MS,
  DEFAULT_MAX_ASYNC_OUTCOMES,
  DEFAULT_NETINTEL_TIMEOUT_MS,
  DEFAULT_PHONE_PREFIX_DIGITS,
  InvalidConfigError,
  MAX_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  REDACTED,
  configFromEnv,
} from '../src/index.js';
import { assertNoLeaks, TEST_API_KEY, TEST_HMAC_SECRET } from './helpers.js';

test('ArgusClient applies defaults and redacts secrets in getConfig()', () => {
  const client = new ArgusClient({ apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET });
  const cfg = client.getConfig();
  assert.deepEqual(cfg, {
    baseUrl: DEFAULT_BASE_URL,
    apiKey: REDACTED,
    hmacSecret: REDACTED,
    hmacKeyVersion: 'v1',
    defaultCountryIso: undefined,
    phonePrefixDigits: DEFAULT_PHONE_PREFIX_DIGITS,
    connectTimeoutMs: DEFAULT_CONNECT_TIMEOUT_MS,
    evalTimeoutMs: DEFAULT_EVAL_TIMEOUT_MS,
    eventsTimeoutMs: DEFAULT_EVENTS_TIMEOUT_MS,
    netIntelTimeoutMs: DEFAULT_NETINTEL_TIMEOUT_MS,
    breakerFailureThreshold: DEFAULT_BREAKER_FAILURE_THRESHOLD,
    breakerOpenDurationMs: DEFAULT_BREAKER_OPEN_DURATION_MS,
    breakerMisconfigurationThreshold: DEFAULT_BREAKER_MISCONFIGURATION_THRESHOLD,
    breakerMaxRetryAfterMs: DEFAULT_BREAKER_MAX_RETRY_AFTER_MS,
    idempotencyKeyPrefix: '',
    maxAsyncOutcomes: DEFAULT_MAX_ASYNC_OUTCOMES,
    disabled: false,
  });

  const inspected = JSON.stringify(client) + inspect(client, { showHidden: true, depth: 5 });
  assertNoLeaks(inspected);
});

test('ArgusClient clamps timeouts, prefix digits, and breaker bounds', () => {
  const mk = (overrides: Record<string, unknown>) =>
    new ArgusClient({ apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, ...overrides }).getConfig();

  assert.equal(mk({ evalTimeoutMs: 1 }).evalTimeoutMs, MIN_TIMEOUT_MS);
  assert.equal(mk({ evalTimeoutMs: 999_999 }).evalTimeoutMs, MAX_TIMEOUT_MS);
  assert.equal(mk({ evalTimeoutMs: -5 }).evalTimeoutMs, DEFAULT_EVAL_TIMEOUT_MS);
  assert.equal(mk({ eventsTimeoutMs: 999_999 }).eventsTimeoutMs, MAX_TIMEOUT_MS);
  assert.equal(mk({ netIntelTimeoutMs: 1 }).netIntelTimeoutMs, MIN_TIMEOUT_MS);
  assert.equal(mk({ connectTimeoutMs: 900, evalTimeoutMs: 400 }).connectTimeoutMs, 400);
  assert.equal(mk({ evalTimeoutMs: 100 }).connectTimeoutMs, 100);
  assert.equal(mk({ phonePrefixDigits: 1 }).phonePrefixDigits, 2);
  assert.equal(mk({ phonePrefixDigits: 15 }).phonePrefixDigits, 7);
  assert.equal(mk({ breakerOpenDurationMs: 1 }).breakerOpenDurationMs, 1_000);
  assert.equal(mk({ breakerOpenDurationMs: 48 * 3_600_000 }).breakerOpenDurationMs, 3_600_000);
  assert.equal(mk({ breakerMisconfigurationThreshold: 5000 }).breakerMisconfigurationThreshold, 1_000);
  assert.equal(mk({ breakerMaxRetryAfterMs: 1 }).breakerMaxRetryAfterMs, 1_000);
  assert.equal(mk({ breakerMaxRetryAfterMs: 3_600_000 }).breakerMaxRetryAfterMs, 300_000);
  assert.equal(mk({ defaultCountryIso: ' id ' }).defaultCountryIso, 'ID');
  assert.equal(mk({ baseUrl: ' https://API.panoptid.online/ ' }).baseUrl, 'https://api.panoptid.online');
  assert.equal(mk({ baseUrl: 'https://argus.example.com:8443/geoip/' }).baseUrl, 'https://argus.example.com:8443/geoip');
});

test('ArgusClient validates baseUrl, credentials, keyVersion, country, and idempotency prefix', () => {
  for (const baseUrl of [
    'http://localhost:8080',
    'http://127.0.0.1',
    'http://[::1]:9000',
    'http://LOCALHOST',
    'https://argus.example.com',
  ]) {
    assert.doesNotThrow(
      () => new ArgusClient({ baseUrl, apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET }),
      `valid baseUrl ${baseUrl}`,
    );
  }

  const invalidCases: readonly [string, Record<string, unknown>][] = [
    ['blank API key', { apiKey: '   ' }],
    ['API key with newline', { apiKey: 'key\r\nX-Injected: 1' }],
    ['API key non-ASCII', { apiKey: 'k\u00e9y' }],
    ['missing HMAC secret', { hmacSecret: '' }],
    ['bad key version', { hmacKeyVersion: 'v0' }],
    ['bad country', { defaultCountryIso: 'IDN' }],
    ['bad idempotency prefix', { idempotencyKeyPrefix: 'a b' }],
    ['plain http remote', { baseUrl: 'http://api.panoptid.online' }],
    ['plain http look-alike', { baseUrl: 'http://localhost.example.com' }],
    ['plain http private IP', { baseUrl: 'http://10.0.0.5' }],
    ['plain http 127.0.0.2', { baseUrl: 'http://127.0.0.2' }],
    ['loopback as userinfo', { baseUrl: 'http://127.0.0.1@example.com' }],
    ['URL credentials', { baseUrl: 'https://user:hunter2@example.com' }],
    ['URL query', { baseUrl: 'https://example.com/?a=b' }],
    ['URL fragment', { baseUrl: 'https://example.com/#' }],
    ['relative URL', { baseUrl: 'api.panoptid.online' }],
    ['ftp scheme', { baseUrl: 'ftp://example.com' }],
    ['empty host', { baseUrl: 'https://' }],
    ['unparsable URL', { baseUrl: 'https://user:hunter2@exa mple.com:x' }],
  ];

  for (const [name, overrides] of invalidCases) {
    assert.throws(
      () =>
        new ArgusClient({
          apiKey: TEST_API_KEY,
          hmacSecret: TEST_HMAC_SECRET,
          ...overrides,
        }),
      (err: unknown) => {
        assert.ok(err instanceof InvalidConfigError, `${name}: expected InvalidConfigError`);
        assertNoLeaks(err.message);
        assert.equal(err.message.includes('hunter2'), false, `${name}: error leaked credentials`);
        return true;
      },
      name,
    );
  }
});

test('disabled client accepts arbitrary invalid settings without throwing', () => {
  const client = new ArgusClient({
    disabled: true,
    baseUrl: '::not-a-url::',
    hmacKeyVersion: 'nonsense',
    hmacSecret: 'x',
    defaultCountryIso: '???',
  });
  assert.equal(client.getConfig().disabled, true);
});

test('configFromEnv reads ARGUS_* variables and applies overrides', () => {
  const cfg = configFromEnv(
    { evalTimeoutMs: 750 },
    {
      ARGUS_BASE_URL: 'https://api.panoptid.online',
      ARGUS_API_KEY: TEST_API_KEY,
      ARGUS_HMAC_SECRET: TEST_HMAC_SECRET,
      ARGUS_DEFAULT_COUNTRY_ISO: 'id',
      ARGUS_PHONE_PREFIX_DIGITS: '6',
      ARGUS_EVAL_TIMEOUT_MS: '400',
      ARGUS_EVENTS_TIMEOUT_MS: '1500',
      ARGUS_MAX_ASYNC_OUTCOMES: '128',
    },
  );
  const resolved = new ArgusClient(cfg).getConfig();
  assert.equal(resolved.defaultCountryIso, 'ID');
  assert.equal(resolved.phonePrefixDigits, 6);
  assert.equal(resolved.evalTimeoutMs, 750);
  assert.equal(resolved.eventsTimeoutMs, 1500);
  assert.equal(resolved.maxAsyncOutcomes, 128);
});
