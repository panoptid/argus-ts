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
import { SafeLogger } from '../src/redact.js';
import { createFixture, jsonReply, LogCollector, TEST_API_KEY, TEST_HMAC_SECRET, TEST_IP, TEST_PHONE } from './helpers.js';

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
  assert.equal(clean.includes(']0;owned'), false);
  assert.equal(clean.includes('\u202e'), false);
  assert.equal(clean.includes('\n'), false);
  assert.equal(clean, 'Example Networks Next');
});

test('createRedactor masks formatted phones, dot-separated + phones, underscore arg_* tokens, and C1/Cf split tokens', () => {
  const redact = createRedactor([TEST_API_KEY, TEST_HMAC_SECRET, 'my_secret_value'], 512);

  const mustRedactCases: readonly [string, string, string][] = [
    ['US formatted phone', 'phone +1 (415) 555-2671 rejected', `phone ${REDACTED} rejected`],
    ['international spaced/dashed phone', 'call +7 999 123-45-67 now', `call ${REDACTED} now`],
    ['national dashed phone', 'sms 8-999-123-45-67', `sms ${REDACTED}`],
    ['hyphen-preceded contiguous digits', 'ref-6281200000123', `ref-${REDACTED}`],
    ['dot-separated + phone with trailing dot', 'dial +7.999.123.4567.', `dial ${REDACTED}.`],
    ['dot-separated + Indonesian phone', 'tel +62.812.0000.0123 failed', `tel ${REDACTED} failed`],
    ['area-code parentheses phone', 'phone (202) 555-0100 ok', `phone ${REDACTED} ok`],
    ['plus with area-code parentheses', 'phone +(415) 555-2671 ok', `phone ${REDACTED} ok`],
    ['8-digit prefix + dashed suffix (no tail leak)', 'num 08120000-0123', `num ${REDACTED}`],
    ['non-date 4-2-2 dashed phone', 'num 0812-34-56', `num ${REDACTED}`],
    ['7-digit + phone', 'seven +1234567', `seven ${REDACTED}`],
    ['percent-encoded + phone', 'url %2B6281200000123', `url %2B${REDACTED}`],
    ['underscore-adjacent arg_* token', 'prefix_arg_live_0123456789abcdef', `prefix_${REDACTED}`],
    ['Cf-split arg_* token', 'arg_live_\u200B0123456789abcdef', REDACTED],
    ['C1-split arg_* token (CSI)', 'arg_live_\u009B0123456789abcdef', REDACTED],
    ['C1-split arg_* token (NEL)', 'arg_live_\u00850123456789abcdef', REDACTED],
    ['underscore + Bidi-split arg_* token', 'prefix_arg_live_\u202E0123456789abcdef', `prefix_${REDACTED}`],
    ['Bidi/Cf-split phone', '+7\u202E999\u200B1234567', REDACTED],
    ['C1-split phone', '+7\u009B9991234567', REDACTED],
    ['Cf-split configured secret', 'my_secret_\u200Bvalue', REDACTED],
    ['C1 and Bidi control stripping', 'bidi \u202E\u009B31mtest', 'bidi test'],
  ];

  for (const [label, input, expected] of mustRedactCases) {
    assert.equal(redact(input), expected, label);
  }

  // redactUrl also masks underscore-adjacent and Cf-split arg_* tokens.
  assert.equal(
    redactUrl('https://example.com/prefix_arg_live_0123456789abcdef'),
    `https://example.com/prefix_${REDACTED}`,
  );
  assert.equal(
    redactUrl('https://example.com/arg_live_\u200B0123456789abcdef'),
    `https://example.com/${REDACTED}`,
  );
});

test('createRedactor strips full ANSI escape sequences (CSI/OSC/DCS/8-bit/Fe) before masking secrets, tokens, and phones', () => {
  const redact = createRedactor([TEST_API_KEY, TEST_HMAC_SECRET, 's3cret'], 512);

  const cases: readonly [string, string, string][] = [
    ['CSI-split secret', 's3\x1b[31mcret', REDACTED],
    ['CSI-split E.164 phone', '+1202\x1b[31m5550100', REDACTED],
    ['CSI-split formatted phone', 'call \x1b[1;31m+1 (415) \x1b[0m555-2671 now', `call ${REDACTED} now`],
    ['CSI-split arg_* token (middle)', 'token arg_live_\x1b[31m0123456789abcdef', `token ${REDACTED}`],
    ['CSI-split arg_* token (tail, no suffix leak)', 'token arg_live_0123456789\x1b[31mabcdef', `token ${REDACTED}`],
    ['OSC BEL-split secret', 's3\x1b]0;window title\x07cret', REDACTED],
    ['OSC ST-split secret', 's3\x1b]0;window title\x1b\\cret', REDACTED],
    ['8-bit CSI-split phone', '+1202\x9b31m5550100', REDACTED],
    ['8-bit OSC-split secret', 's3\x9d0;title\x9ccret', REDACTED],
    ['DCS-split secret', 's3\x1bPdcs payload\x1b\\cret', REDACTED],
    ['2-byte Fe escape / unterminated OSC split secret', 's3\x1b]cret', REDACTED],
    ['BEL between a word and a phone', 'tel\x07202-555-0100', `tel${REDACTED}`],
    ['CSI between a word and a phone', 'tel\x1b[31m(202) 555-0100', `tel${REDACTED}`],
    ['CSI between a word and dashed phone', 'tel\x1b[31m202-555-0100', `tel${REDACTED}`],
    ['Bidi override between a word and a phone', 'call\u202a202-555-0100', `call${REDACTED}`],
    ['arg_* token split between a letter and a digit', 'arg_live\x07_abc\x1b[0m0123456789', REDACTED],
    ['configured secret and BEL-separated phone in same text', 's3\x1b[31mcret tel\x07202-555-0100', `${REDACTED} tel${REDACTED}`],
    ['NUL between a letter and a digit of a secret', 's\x003cret', REDACTED],
    ['secret split between a letter and a digit, and a phone after a word', 's\x073cret tel\x07202-555-0100', `${REDACTED} tel${REDACTED}`],
    ['plain colored text strips SGR cleanly', 'hello \x1b[32mworld\x1b[0m', 'hello world'],
  ];

  for (const [label, input, expected] of cases) {
    assert.equal(redact(input), expected, label);
  }
});

test('createRedactor preserves IPv4/IPv6, ISO timestamps, ruleset versions, UUIDs, entity hashes, host:port, and durations', () => {
  const redact = createRedactor([TEST_API_KEY, TEST_HMAC_SECRET], 512);

  const mustKeepCases: readonly [string, string][] = [
    ['IPv4 TEST-NET-3', '203.0.113.42'],
    ['IPv4 TEST-NET-2', '198.51.100.10'],
    ['IPv4 TEST-NET-1', '192.0.2.123'],
    ['IPv4 loopback with port', '127.0.0.1:8080'],
    ['IPv6 compressed', '2001:db8::1'],
    ['IPv6 full', '2001:0db8:85a3:0000:0000:8a2e:0370:7334'],
    ['IPv4-mapped IPv6', '::ffff:198.51.100.10'],
    ['ISO date', '2026-12-29'],
    ['parenthesized ISO date', '(2026-12-29)'],
    ['ISO timestamp UTC', '2026-12-29T12:00:00Z'],
    ['ISO timestamp millis', '2026-12-29T12:00:00.123Z'],
    ['ISO timestamp nanos', '2026-12-29T12:00:00.123456789Z'],
    ['ISO timestamp positive offset', '2026-12-29T12:00:00+02:00'],
    ['ISO timestamp negative offset', '2026-12-29T12:00:00-05:00'],
    ['ISO space-separated datetime', '2026-12-29 12:00:00Z'],
    ['ruleset version', '2026-12-11.1'],
    ['UUIDv7 mixed hex', '019b8a14-c210-7d3e-8b1a-4f9e2c1108ab'],
    ['UUIDv7 12-digit tail', '019b1234-5678-7abc-8def-012345678901'],
    ['UUIDv7 all-digit', '12345678-1234-7123-8123-123456789012'],
    ['parenthesized all-digit UUID', '(12345678-1234-7123-8123-123456789012)'],
    ['versioned entity hash', 'v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5'],
    ['versioned entity hash all-digit hex', 'v1:0123456789012345678901234567890123456789012345678901234567890123'],
    ['v2 entity hash', 'v2:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'],
    ['host with port', 'host:8080'],
    ['latency duration', '1500ms'],
  ];

  for (const [label, input] of mustKeepCases) {
    assert.equal(redact(input), input, `must not over-redact ${label}`);
  }

  // Combined realistic message preserves safe metadata while redacting the phone number.
  const combined =
    'ts=2026-12-29T12:00:00Z ruleset=2026-12-11.1 ip=203.0.113.42 host:8080 latency=1500ms id=019b1234-5678-7abc-8def-012345678901 hash=v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5 phone=+1 (415) 555-2671';
  const expectedCombined =
    `ts=2026-12-29T12:00:00Z ruleset=2026-12-11.1 ip=203.0.113.42 host:8080 latency=1500ms id=019b1234-5678-7abc-8def-012345678901 hash=v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5 phone=${REDACTED}`;
  assert.equal(redact(combined), expectedCombined);
});

test('SafeLogger and createRedactor redact numeric values >= 1e7 while keeping smaller operational numbers', () => {
  const logs = new LogCollector();
  const redactor = createRedactor([TEST_API_KEY]);
  const safeLogger = new SafeLogger(logs, redactor);

  safeLogger.log('warn', 'structured phone context', {
    phone: 79991234567,
    negativePhone: -79991234567,
    thresholdExact: 10_000_000,
    nested: { msisdn: 79991234567, safePort: 8080 },
    list: [79991234567, 503],
    belowThreshold: 9_999_999,
    status: 503,
    retry_in_ms: 15_000,
  });

  assert.equal(logs.records.length, 1);
  const ctx = logs.records[0]!.context as Record<string, unknown>;
  assert.equal(ctx.phone, REDACTED);
  assert.equal(ctx.negativePhone, REDACTED);
  assert.equal(ctx.thresholdExact, REDACTED);
  assert.deepEqual(ctx.nested, { msisdn: REDACTED, safePort: 8080 });
  assert.deepEqual(ctx.list, [REDACTED, 503]);
  assert.equal(ctx.belowThreshold, 9_999_999);
  assert.equal(ctx.status, 503);
  assert.equal(ctx.retry_in_ms, 15_000);
  assert.equal(logs.dump().includes('79991234567'), false);

  // Non-string numeric inputs passed directly to createRedactor (e.g. thrown numeric errors) are also redacted.
  assert.equal(redactor(79991234567 as unknown as string), REDACTED);
  assert.equal(redactor(10_000_000 as unknown as string), REDACTED);
  assert.equal(redactor(9_999_999 as unknown as string), '9999999');
  assert.equal(redactor(503 as unknown as string), '503');
});

test('createRedactor runs in linear time on large adversarial inputs', () => {
  const redact = createRedactor([TEST_API_KEY, TEST_HMAC_SECRET]);

  const adversarialInputs: readonly [string, string][] = [
    ['512KB spaced near-miss digits', '1 1 1 1 1 1 1    '.repeat(32_000)],
    ['512KB plus-dot near-miss digits', '+1...1...1...1...1...1....'.repeat(20_000)],
    ['512KB dashed near-miss digits + LF', `${'1-2-3-4-5-6-7a'.repeat(36_000)}\n`],
    ['512KB UUID prefix near-misses', '019b1234-5678-7abc-8def-'.repeat(21_000)],
    ['512KB open-paren flood', `${'('.repeat(250_000)}12345)`],
    ['1MB versioned-hash near-miss', `v${'1'.repeat(1_000_000)}`],
    ['1MB alternating digits and spaces', '1 '.repeat(500_000)],
    ['512KB repeated ESC ] (unterminated OSC)', '\x1b]'.repeat(256_000)],
    ['512KB repeated ESC ] + text', '\x1b]a'.repeat(170_000)],
    ['512KB unterminated CSI flood', '\x1b[0'.repeat(170_000)],
    ['512KB repeated ESC P (unterminated DCS)', '\x1bP'.repeat(256_000)],
    ['512KB repeated 8-bit OSC introducer', '\x9d'.repeat(512_000)],
    ['1MB letter-CSI-digit boundary flood', 'a\x1b[31m1'.repeat(140_000)],
  ];

  for (const [label, payload] of adversarialInputs) {
    const started = performance.now();
    const out = redact(payload);
    const elapsedMs = performance.now() - started;
    assert.ok(out.length <= 259, `${label}: output length must be bounded`);
    assert.ok(elapsedMs < 1_000, `${label}: redaction took ${elapsedMs.toFixed(1)}ms (expected linear time < 1000ms)`);
  }
});
