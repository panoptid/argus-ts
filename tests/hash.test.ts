import assert from 'node:assert/strict';
import test from 'node:test';
import { inspect } from 'node:util';
import {
  EntityHasher,
  InvalidConfigError,
  KIND_ACCOUNT,
  KIND_DEVICE,
  KIND_PHONE,
  canonicalAccount,
  canonicalDevice,
  isValidEntityHash,
} from '../src/index.js';
import {
  GOLDEN_ACCOUNT_HASH,
  GOLDEN_DEVICE_HASH,
  GOLDEN_PHONE_HASH,
  TEST_ACCOUNT,
  TEST_DEVICE,
  TEST_HMAC_SECRET,
  TEST_PHONE,
} from './helpers.js';

test('EntityHasher matches all three published PanoptID golden vectors', () => {
  const hasher = new EntityHasher(TEST_HMAC_SECRET, 'v1');
  assert.equal(hasher.hashPhone(TEST_PHONE), GOLDEN_PHONE_HASH);
  assert.equal(hasher.hashAccount(TEST_ACCOUNT), GOLDEN_ACCOUNT_HASH);
  assert.equal(hasher.hashDevice(TEST_DEVICE), GOLDEN_DEVICE_HASH);
  assert.equal(isValidEntityHash(GOLDEN_PHONE_HASH), true);
  assert.equal(isValidEntityHash(GOLDEN_ACCOUNT_HASH), true);
  assert.equal(isValidEntityHash(GOLDEN_DEVICE_HASH), true);
});

test('EntityHasher canonicalization trims ONLY space/tab/LF/CR/NUL/VT and ASCII-lowercases accounts', () => {
  const hasher = new EntityHasher(TEST_HMAC_SECRET, 'v1');

  assert.equal(hasher.hashAccount(' \t\r\n\0\vUser_42@Example.COM\n '), GOLDEN_ACCOUNT_HASH);
  assert.equal(hasher.hashDevice('\n dev-9f8e7d6c\t'), GOLDEN_DEVICE_HASH);
  assert.notEqual(hasher.hashDevice('ABC'), hasher.hashDevice('abc'));

  // Non-ASCII letters (U+00C0, U+0130), NBSP (U+00A0), and form-feed (\f) MUST NOT be altered or trimmed.
  assert.equal(canonicalAccount('\u00c0\u0130I\u00a0'), '\u00c0\u0130i\u00a0');
  assert.equal(canonicalAccount('\fUser\f'), '\fuser\f');
  assert.equal(canonicalDevice('\u00a0Dev-1\u00a0'), '\u00a0Dev-1\u00a0');

  // Entity kinds are domain-separated.
  assert.notEqual(hasher.hash(KIND_PHONE, '42'), hasher.hash(KIND_ACCOUNT, '42'));
  assert.notEqual(hasher.hash(KIND_ACCOUNT, '42'), hasher.hash(KIND_DEVICE, '42'));

  // Key version is a label prefix and does not alter the HMAC digest.
  const v1 = hasher.hashPhone(TEST_PHONE);
  const v2 = new EntityHasher(TEST_HMAC_SECRET, 'v2').hashPhone(TEST_PHONE);
  assert.equal(v2, `v2${v1.slice(2)}`);
});

test('EntityHasher rejects invalid secret, key versions, and non-E.164 phone numbers', () => {
  assert.throws(() => new EntityHasher('', 'v1'), InvalidConfigError);
  for (const version of ['', '1', 'v0', 'v01', 'V1', 'v1\n', 'v1a', 'v']) {
    assert.throws(() => new EntityHasher('secret', version), InvalidConfigError, `version=${JSON.stringify(version)}`);
  }

  const hasher = new EntityHasher(TEST_HMAC_SECRET, 'v1');
  for (const badPhone of ['', '12025550100', '+02025550100', '+12345', '+1234567890123456', '+1 (202) 555-0100']) {
    assert.throws(() => hasher.hashPhone(badPhone), RangeError, `badPhone=${JSON.stringify(badPhone)}`);
  }
});

test('EntityHasher never exposes its secret in JSON, toString, or util.inspect', () => {
  const hasher = new EntityHasher(TEST_HMAC_SECRET, 'v1');
  const rendered = [
    JSON.stringify(hasher),
    String(hasher),
    inspect(hasher, { showHidden: true, depth: 5 }),
  ].join('\n');
  assert.equal(rendered.includes(TEST_HMAC_SECRET), false);
  assert.ok(rendered.includes('***REDACTED***'));
});
