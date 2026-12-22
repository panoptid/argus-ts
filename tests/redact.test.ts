import assert from 'node:assert/strict';
import test from 'node:test';
import {
  REDACTED,
  createRedactor,
  redactUrl,
  sanitizeTerminalText,
} from '../src/index.js';
import { createFixture, jsonReply, TEST_API_KEY, TEST_HMAC_SECRET, TEST_IP, TEST_PHONE } from './helpers.js';

test('createRedactor masks apiKey, hmacSecret, Bearer tokens, arg_* tokens, and 8+ digit runs', () => {
  const redact = createRedactor([TEST_API_KEY, TEST_HMAC_SECRET]);

  assert.equal(redact('connection refused'), 'connection refused');
  assert.equal(redact(`bad ${TEST_API_KEY}`), `bad ${REDACTED}`);
  assert.equal(redact(`secret ${TEST_HMAC_SECRET}`), `secret ${REDACTED}`);
  assert.equal(redact('Authorization: Bearer abc.def_123'), `Authorization: Bearer ${REDACTED}`);
  assert.equal(redact('token arg_live_0123456789abcdef rejected'), `token ${REDACTED} rejected`);
  assert.equal(redact(`call ${TEST_PHONE} now`), `call ${REDACTED} now`);
  assert.equal(redact('phone 6281200000123 failed'), `phone ${REDACTED} failed`);
  assert.equal(redact('eight 12345678 and +87654321'), `eight ${REDACTED} and ${REDACTED}`);
  assert.equal(redact('long 1234567890123456 and +123456789012345678'), `long ${REDACTED} and ${REDACTED}`);
  assert.equal(redact('short 1234567 and 12345 and status 503'), 'short 1234567 and 12345 and status 503');
  assert.equal(redact('line\r\nbreak\tkept'), 'line  break kept');
  assert.ok(redact('é'.repeat(500)).length <= 259);
});

test('client never logs raw HTTP response bodies even when body contains sensitive strings', async () => {
  const sensitiveBody = `raw body containing ${TEST_PHONE} and arg_secret_1234567890 and ${TEST_API_KEY}`;
  const f = await createFixture(jsonReply(500, sensitiveBody));
  try {
    const decision = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(decision.failOpen, true);
    const allLogs = f.logs.dump() + (decision.error?.message ?? '');
    assert.equal(allLogs.includes('raw body containing'), false);
    assert.equal(allLogs.includes(TEST_PHONE), false);
    assert.equal(allLogs.includes('arg_secret_1234567890'), false);
    assert.equal(allLogs.includes(TEST_API_KEY), false);
  } finally {
    await f.close();
  }
});

test('redactUrl masks credentials, query strings, fragments, and control chars', () => {
  assert.equal(redactUrl('https://user:hunter2@api.panoptid.online/path?token=secret#frag'), 'https://[REDACTED]@api.panoptid.online/path?[REDACTED]');
  assert.equal(redactUrl('http://127.0.0.1:8080/v1?a=1'), 'http://127.0.0.1:8080/v1?[REDACTED]');
  assert.equal(redactUrl('https://example.com/\r\nfoo').includes('\r'), false);
  assert.ok(redactUrl(`https://example.com/${'a'.repeat(300)}`).length <= 203);
});

test('sanitizeTerminalText strips ANSI escapes and Unicode bidi overrides', () => {
  const dirty = 'Example\u001b]0;owned\u0007 Networks\u202e\nNext';
  const clean = sanitizeTerminalText(dirty, 80);
  assert.equal(clean.includes('\u001b'), false);
  assert.equal(clean.includes('\u0007'), false);
  assert.equal(clean.includes('\u202e'), false);
  assert.equal(clean.includes('\n'), false);
  assert.ok(clean.includes('Example'));
  assert.ok(clean.includes('Networks Next'));
});
