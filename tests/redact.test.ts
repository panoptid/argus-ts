import assert from 'node:assert/strict';
import test from 'node:test';
import { inspect } from 'node:util';
import {
  ArgusClient,
  ArgusError,
  REDACTED,
  Reasons,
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

test('redactUrl masks credentials, query strings, fragments, C0/C1 controls, Unicode Bidi overrides, and arg_* tokens', () => {
  assert.equal(redactUrl('https://user:hunter2@api.panoptid.online/path?token=secret#frag'), 'https://[REDACTED]@api.panoptid.online/path?[REDACTED]');
  assert.equal(redactUrl('http://127.0.0.1:8080/v1?a=1'), 'http://127.0.0.1:8080/v1?[REDACTED]');
  assert.equal(redactUrl('https://example.com/\r\nfoo').includes('\r'), false);
  assert.ok(redactUrl(`https://example.com/${'a'.repeat(300)}`).length <= 203);

  const dirtyUrl =
    'https://example.com/\u0085\u009B31m\u202A\u202E\u2066\u2069\u200E\u200F\u061C/arg_live_0123456789abcdef';
  const safeUrl = redactUrl(dirtyUrl);
  assert.equal(safeUrl.includes('\u0085'), false);
  assert.equal(safeUrl.includes('\u009B'), false);
  assert.ok(safeUrl.includes('%85%9B31m'));
  for (const bidi of ['\u202A', '\u202E', '\u2066', '\u2069', '\u200E', '\u200F', '\u061C']) {
    assert.equal(safeUrl.includes(bidi), false, `bidi ${bidi.codePointAt(0)?.toString(16)} must be stripped`);
  }
  assert.equal(safeUrl.includes('arg_live_0123456789abcdef'), false);
  assert.ok(safeUrl.includes(REDACTED));
});

test('ArgusError redacts cause chains, RFC 9457 problem fields, toJSON, and util.inspect', async () => {
  const secretToken = 'arg_live_9876543210fedcba';
  const phoneDigits = '6281200000123';

  // 1. Transport error with nested cause chain and enumerable secret properties.
  const nestedCause = new Error(
    `inner failed key=${TEST_API_KEY} hmac=${TEST_HMAC_SECRET} tok=${secretToken} phone=${TEST_PHONE}`,
  );
  const outerCause = new Error(`outer failed bearer=Bearer my_secret_token digits=${phoneDigits}`, {
    cause: nestedCause,
  }) as Error & { headers?: Record<string, string> };
  outerCause.headers = { Authorization: `Bearer ${TEST_API_KEY}` };

  const transportClient = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      evalTimeoutMs: 500,
    },
    {
      logger: {},
      fetch: async () => {
        throw outerCause;
      },
    },
  );

  const transportDecision = await transportClient.evaluateOtpSend({ ip: TEST_IP });
  assert.equal(transportDecision.failOpen, true);
  assert.ok(transportDecision.error instanceof ArgusError);

  const transportDumps = [
    JSON.stringify(transportDecision.error),
    inspect(transportDecision.error, { showHidden: true, depth: 10 }),
    inspect(transportDecision.error, { customInspect: false, showHidden: true, depth: 10 }),
    String(transportDecision.error.stack ?? ''),
    String((transportDecision.error.cause as Error | undefined)?.message ?? ''),
    String((transportDecision.error.cause as Error | undefined)?.stack ?? ''),
    String(((transportDecision.error.cause as Error | undefined)?.cause as Error | undefined)?.message ?? ''),
    String(((transportDecision.error.cause as Error | undefined)?.cause as Error | undefined)?.stack ?? ''),
  ].join('\n');

  for (const forbidden of [TEST_API_KEY, TEST_HMAC_SECRET, secretToken, TEST_PHONE, phoneDigits, 'my_secret_token']) {
    assert.equal(transportDumps.includes(forbidden), false, `leaked ${forbidden} in transport ArgusError`);
  }
  assert.equal('headers' in (transportDecision.error.cause as object), false, 'raw enumerable properties stripped');
  assert.ok(transportDumps.includes(REDACTED));

  // 2. RFC 9457 Problem response containing secrets & phone runs in title, detail, instance, and errors[].message.
  const problemBody = JSON.stringify({
    type: `https://argus.example/problems/${secretToken}`,
    title: `Rejected ${TEST_API_KEY} for ${TEST_PHONE}`,
    status: 422,
    detail: `hmac=${TEST_HMAC_SECRET} token=${secretToken} phone=${phoneDigits}`,
    instance: `/v1/evaluate/${TEST_API_KEY}?phone=${TEST_PHONE}`,
    errors: [
      {
        field: 'phone',
        code: 'invalid',
        message: `bad value ${TEST_PHONE} with ${TEST_API_KEY} and ${secretToken}`,
      },
    ],
  });

  const f = await createFixture(jsonReply(422, problemBody));
  try {
    const problemDecision = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(problemDecision.failOpen, true);
    assert.ok(problemDecision.error instanceof ArgusError);
    assert.ok(problemDecision.error.problem);

    const problemDumps = [
      JSON.stringify(problemDecision.error),
      JSON.stringify(problemDecision.error.problem),
      inspect(problemDecision.error, { showHidden: true, depth: 10 }),
      inspect(problemDecision.error, { customInspect: false, showHidden: true, depth: 10 }),
      problemDecision.error.message,
      problemDecision.error.detail,
    ].join('\n');

    for (const forbidden of [TEST_API_KEY, TEST_HMAC_SECRET, secretToken, TEST_PHONE, phoneDigits]) {
      assert.equal(problemDumps.includes(forbidden), false, `leaked ${forbidden} in problem ArgusError`);
    }
    assert.ok(problemDecision.error.problem.title.includes(REDACTED));
    assert.ok(problemDecision.error.problem.detail?.includes(REDACTED));
    assert.ok(problemDecision.error.problem.instance?.includes(REDACTED));
    assert.ok(problemDecision.error.problem.errors?.[0]?.message.includes(REDACTED));
  } finally {
    await f.close();
  }

  // 3. Direct ArgusError construction with circular cause never throws and redacts arg_* / phone runs.
  const circular: Error & { cause?: unknown } = new Error(`direct ${secretToken} ${TEST_PHONE}`);
  circular.cause = circular;
  const directErr = new ArgusError({
    op: 'evaluate',
    reason: Reasons.InternalError,
    code: 'INTERNAL_ERROR',
    detail: `detail ${secretToken}`,
    cause: circular,
  });
  const directDump = JSON.stringify(directErr) + inspect(directErr);
  assert.equal(directDump.includes(secretToken), false);
  assert.equal(directDump.includes(TEST_PHONE), false);
  assert.ok(directDump.includes(REDACTED));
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
