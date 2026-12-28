import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  Actions,
  ArgusClient,
  ArgusError,
  Channels,
  Reasons,
  USER_AGENT,
  type Channel,
  type KnownChannel,
} from '../src/index.js';
import {
  ALLOW_BODY,
  assertNoLeaks,
  assertStrictEvaluateBody,
  createFixture,
  GOLDEN_ACCOUNT_HASH,
  GOLDEN_DEVICE_HASH,
  GOLDEN_PHONE_HASH,
  jsonReply,
  StubServer,
  TEST_ACCOUNT,
  TEST_API_KEY,
  TEST_DECISION_ID,
  TEST_DEVICE,
  TEST_HMAC_SECRET,
  TEST_IP,
  TEST_PHONE,
} from './helpers.js';

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

test('evaluateOtpSend sends canonical wire payload, headers, and leaks no PII', async () => {
  const f = await createFixture(jsonReply(200, ALLOW_BODY), { idempotencyKeyPrefix: 'shop:' });
  try {
    const decision = await f.client.evaluateOtpSend({
      ip: TEST_IP,
      phone: '+1 (202) 555-0100',
      accountId: ' User_42@Example.com ',
      deviceId: TEST_DEVICE,
      channel: 'SMS',
      ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      attestation: {
        status: 'pass',
        provider: 'play_integrity',
        verifiedAt: new Date('2026-12-20T11:59:00.000Z'),
      },
      eventId: 'evt_1',
      idempotencyKey: 'otp-1',
    });

    assert.equal(decision.failOpen, false);
    assert.equal(decision.isAllowed(), true);
    assert.equal(decision.isBlocked(), false);
    assert.equal(decision.isChallenged(), false);
    assert.equal(decision.decisionId, TEST_DECISION_ID);

    const req = f.server.last();
    assert.equal(req.method, 'POST');
    assert.equal(req.url, '/v1/evaluate');
    assert.equal(req.headers.authorization, `Bearer ${TEST_API_KEY}`);
    assert.equal(req.headers['content-type'], 'application/json');
    assert.equal(req.headers.accept, 'application/json');
    assert.equal(req.headers['idempotency-key'], 'shop:otp-1');
    assert.equal(req.headers['user-agent'], USER_AGENT);

    const parsed = assertStrictEvaluateBody(req.body);
    assert.deepEqual(parsed, {
      event_id: 'evt_1',
      event_type: 'otp.send',
      occurred_at: '2026-12-20T12:00:00.000Z',
      ip: TEST_IP,
      entities: {
        phone_hash: GOLDEN_PHONE_HASH,
        account_hash: GOLDEN_ACCOUNT_HASH,
        device_hash: GOLDEN_DEVICE_HASH,
      },
      attributes: {
        phone_prefix: '+12025',
        phone_country_iso: 'US',
        channel: 'sms',
      },
      signals: {
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        attestation: {
          status: 'pass',
          provider: 'play_integrity',
          verified_at: '2026-12-20T11:59:00.000Z',
        },
      },
    });
    assertNoLeaks(req.body);
    assertNoLeaks(f.logs.dump());
  } finally {
    await f.close();
  }
});

test('evaluateLoginAttempt omits empty optional groups and canonicalizes IPv6', async () => {
  const f = await createFixture(jsonReply(200, ALLOW_BODY));
  try {
    await f.client.evaluateLoginAttempt({ ip: '2001:DB8:0:0::1' });
    const req = f.server.last();
    const parsed = assertStrictEvaluateBody(req.body);
    assert.equal(parsed.event_type, 'auth.login_attempt');
    assert.equal(parsed.ip, '2001:db8::1');
    assert.ok(String(parsed.event_id).startsWith('evt_'));
    assert.equal('entities' in parsed, false);
    assert.equal('attributes' in parsed, false);
    assert.equal('signals' in parsed, false);
    assert.equal(req.headers['idempotency-key'], undefined);
  } finally {
    await f.close();
  }
});

test('evaluate parses full decision response and ignores server-spoofed fail_open', async () => {
  const f = await createFixture(
    jsonReply(
      200,
      JSON.stringify({
        decision_id: TEST_DECISION_ID,
        decision: 'challenge',
        ruleset_version: '2026-12-11.1',
        reasons: ['low_prefix_verify_rate'],
        shadow: {
          decision: 'block',
          matched_rules: [{ rule_id: 'r1', action: 'block', reason_code: 'burst' }],
        },
        degraded: true,
        degraded_components: ['state_store'],
        degraded_signals: ['ja4_absent'],
        enrichment: { ip_country_iso: 'DE', asn: 64500, net_type: 'hosting', is_tor: true },
        fail_open: true,
        fail_open_reason: 'spoofed',
      }),
    ),
  );
  try {
    const d = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(d.decision, Actions.Challenge);
    assert.equal(d.isChallenged(), true);
    assert.equal(d.isAllowed(), false);
    assert.equal(d.isBlocked(), false);
    assert.equal(d.failOpen, false);
    assert.equal(d.failOpenReason, undefined);
    assert.equal(d.error, undefined);
    assert.deepEqual(d.reasons, ['low_prefix_verify_rate']);
    assert.deepEqual(d.shadow, {
      decision: 'block',
      matchedRules: [{ ruleId: 'r1', action: 'block', reasonCode: 'burst' }],
    });
    assert.deepEqual(d.enrichment, {
      ipCountryIso: 'DE',
      asn: 64500,
      netType: 'hosting',
      isTor: true,
    });
    const serialized = JSON.parse(JSON.stringify(d)) as Record<string, unknown>;
    assert.equal(serialized.decision, 'challenge');
    assert.equal(serialized.fail_open, false);
  } finally {
    await f.close();
  }
});

test('evaluate marketCountryIso is strictly opt-in and rate-limited warns + omits on invalid format', async () => {
  const f = await createFixture(jsonReply(200, ALLOW_BODY), { defaultCountryIso: 'ID' });
  try {
    // Omitted: NEVER derived from defaultCountryIso or phone.
    await f.client.evaluateOtpSend({ ip: TEST_IP, phone: '0812-0000-0123' });
    const first = assertStrictEvaluateBody(f.server.last().body);
    assert.deepEqual(first.attributes, { phone_prefix: '+62812', phone_country_iso: 'ID' });
    assert.equal(f.server.last().body.includes('market_country_iso'), false);

    // Explicit valid marketCountryIso is trimmed + ASCII-uppercased independently of phone country.
    await f.client.evaluateOtpSend({
      ip: TEST_IP,
      phone: '+491701234567',
      marketCountryIso: ' id ',
      channel: Channels.Sms,
    });
    const second = assertStrictEvaluateBody(f.server.last().body);
    assert.deepEqual(second.attributes, {
      phone_prefix: '+49170',
      phone_country_iso: 'DE',
      market_country_iso: 'ID',
      channel: 'sms',
    });

    // Invalid marketCountryIso is omitted and emits rate-limited warning.
    for (let i = 0; i < 3; i += 1) {
      await f.client.evaluateOtpSend({ ip: TEST_IP, marketCountryIso: 'IDN' });
      assert.equal(f.server.last().body.includes('market_country_iso'), false);
    }
    assert.equal(f.logs.count('warn', 'invalid marketCountryIso'), 1);

    f.clock.advance(10_000);
    await f.client.evaluateOtpSend({ ip: TEST_IP, marketCountryIso: 'I\u0130' });
    assert.equal(f.server.last().body.includes('market_country_iso'), false);
    assert.equal(f.logs.count('warn', '"suppressed":2'), 1);
  } finally {
    await f.close();
  }
});

test('evaluate channel supports 13 well-known OTP channels, custom slugs, normalization, legacy wire values, and fail-open invalid rejection', async () => {
  // Compile-time type contract: KnownChannel is assignable to Channel, custom slugs are assignable to Channel.
  const known: KnownChannel = Channels.Telegram;
  const custom: Channel = 'telegram-gateway';
  assert.equal(known, 'telegram');
  assert.equal(custom, 'telegram-gateway');

  // Verify the 13 well-known Channels constants and absence of removed Web/Mobile constants.
  assert.deepEqual(Channels, {
    Sms: 'sms',
    WhatsApp: 'whatsapp',
    Telegram: 'telegram',
    Viber: 'viber',
    Voice: 'voice',
    FlashCall: 'flashcall',
    Push: 'push',
    Rcs: 'rcs',
    Email: 'email',
    Line: 'line',
    Zalo: 'zalo',
    WeChat: 'wechat',
    KakaoTalk: 'kakaotalk',
  });
  assert.equal('Web' in Channels, false);
  assert.equal('Mobile' in Channels, false);

  const f = await createFixture(jsonReply(200, ALLOW_BODY));
  try {
    // Well-known OTP delivery channels.
    for (const ch of [
      Channels.Sms,
      Channels.WhatsApp,
      Channels.Telegram,
      Channels.Viber,
      Channels.Voice,
      Channels.FlashCall,
      Channels.Push,
      Channels.Rcs,
      Channels.Email,
      Channels.Line,
      Channels.Zalo,
      Channels.WeChat,
      Channels.KakaoTalk,
    ]) {
      await f.client.evaluateOtpSend({ ip: TEST_IP, channel: ch });
      const body = assertStrictEvaluateBody(f.server.last().body);
      assert.deepEqual(body.attributes, { channel: ch });
    }

    // Custom channel slugs (2-char min, hyphen, underscore, 32-char max).
    const maxSlug = `a${'0123456789_-'.repeat(2)}abcdefg`;
    assert.equal(maxSlug.length, 32);
    for (const slug of ['vk', 'telegram-gateway', 'whatsapp_business', maxSlug]) {
      await f.client.evaluateOtpSend({ ip: TEST_IP, channel: slug });
      const body = assertStrictEvaluateBody(f.server.last().body);
      assert.deepEqual(body.attributes, { channel: slug });
    }

    // Uppercase & whitespace normalization.
    for (const [raw, expected] of [
      ['Telegram', 'telegram'],
      ['  FlashCall  ', 'flashcall'],
      ['WhatsApp_Business', 'whatsapp_business'],
      ['VK', 'vk'],
    ] as const) {
      await f.client.evaluateOtpSend({ ip: TEST_IP, channel: raw });
      const body = assertStrictEvaluateBody(f.server.last().body);
      assert.deepEqual(body.attributes, { channel: expected });
    }

    // Legacy wire compatibility: "web" and "mobile" remain valid open slugs when passed as strings.
    for (const legacy of ['web', 'mobile']) {
      await f.client.evaluateOtpSend({ ip: TEST_IP, channel: legacy });
      const body = assertStrictEvaluateBody(f.server.last().body);
      assert.deepEqual(body.attributes, { channel: legacy });
    }

    // Blank/whitespace channels are omitted cleanly without warning.
    for (const blank of ['', '   ']) {
      await f.client.evaluateOtpSend({ ip: TEST_IP, channel: blank });
      const body = assertStrictEvaluateBody(f.server.last().body);
      assert.equal('attributes' in body, false);
    }
    assert.equal(f.logs.count('warn', 'invalid channel'), 0);

    // Invalid slugs are omitted fail-open with rate-limited warning and no PII leak.
    const invalidSlugs = [
      'a',
      '__empty__',
      'sms/wa',
      'sms!',
      '1sms',
      'a'.repeat(33),
      '\u212Aakaotalk',
      TEST_PHONE,
    ];
    for (const bad of invalidSlugs) {
      const d = await f.client.evaluateOtpSend({ ip: TEST_IP, channel: bad });
      assert.equal(d.failOpen, false, `bad channel=${bad}`);
      const body = assertStrictEvaluateBody(f.server.last().body);
      assert.equal('attributes' in body, false, `bad channel=${bad} must be omitted`);
    }
    assert.equal(f.logs.count('warn', 'invalid channel'), 1);

    // Next invalid channel after rate-limit window emits suppressed count.
    f.clock.advance(10_000);
    await f.client.evaluateOtpSend({ ip: TEST_IP, channel: 'sms!' });
    assert.equal(f.logs.count('warn', `"suppressed":${invalidSlugs.length - 1}`), 1);
    assertNoLeaks(f.logs.dump());
  } finally {
    await f.close();
  }
});

test('phone_country_iso from number prefix ALWAYS wins over caller phoneCountryIso fallback', async () => {
  const f = await createFixture(jsonReply(200, ALLOW_BODY));
  try {
    // +7700... is KZ even if caller supplies RU.
    await f.client.evaluateOtpSend({ ip: TEST_IP, phone: '+77000000123', phoneCountryIso: 'RU' });
    let body = assertStrictEvaluateBody(f.server.last().body);
    assert.deepEqual(body.attributes, { phone_prefix: '+77000', phone_country_iso: 'KZ' });

    // Unknown prefix (+999...) falls back to caller-supplied phoneCountryIso.
    await f.client.evaluateOtpSend({ ip: TEST_IP, phone: '+99912345678', phoneCountryIso: 'xk' });
    body = assertStrictEvaluateBody(f.server.last().body);
    assert.deepEqual(body.attributes, { phone_prefix: '+99912', phone_country_iso: 'XK' });

    // Short E.164 hides last 4 digits.
    await f.client.evaluateOtpSend({ ip: TEST_IP, phone: '+6831234' });
    body = assertStrictEvaluateBody(f.server.last().body);
    assert.deepEqual(body.attributes, { phone_prefix: '+683', phone_country_iso: 'NU' });
  } finally {
    await f.close();
  }
});

test('evaluate fails open on HTTP errors, bad JSON, unknown verdicts, and transport failures', async () => {
  const clockProblem = JSON.stringify({
    type: 'https://argus.example/problems/validation-failed',
    title: 'Validation Failed',
    status: 422,
    errors: [{ field: 'occurred_at', code: 'out_of_range', message: 'clock skew' }],
  });

  const cases: readonly {
    name: string;
    handler: ReturnType<typeof jsonReply>;
    reason: string;
    status: number;
    level: 'warn' | 'error';
    logText: string;
  }[] = [
    { name: '500', handler: jsonReply(500, '{"title":"Internal Server Error","status":500}'), reason: 'http_500', status: 500, level: 'warn', logText: 'Internal Server Error' },
    { name: '503 empty', handler: jsonReply(503, ''), reason: 'http_503', status: 503, level: 'warn', logText: '' },
    { name: '401', handler: jsonReply(401, '{"title":"Unauthorized"}'), reason: 'http_401', status: 401, level: 'error', logText: 'MISCONFIGURATION' },
    { name: '403', handler: jsonReply(403, ''), reason: 'http_403', status: 403, level: 'error', logText: 'MISCONFIGURATION' },
    { name: '404', handler: jsonReply(404, 'not found'), reason: 'http_404', status: 404, level: 'error', logText: 'MISCONFIGURATION' },
    { name: '422 clock', handler: jsonReply(422, clockProblem), reason: 'http_422', status: 422, level: 'error', logText: 'synchronize it (NTP)' },
    { name: '429', handler: jsonReply(429, '', { 'Retry-After': '1' }), reason: Reasons.RateLimited, status: 429, level: 'warn', logText: 'rate limited' },
    { name: 'HTML 200', handler: jsonReply(200, '<html>captive portal</html>'), reason: Reasons.InvalidResponse, status: 200, level: 'warn', logText: '' },
    { name: 'unrelated JSON', handler: jsonReply(200, '{"status":"ok"}'), reason: Reasons.InvalidResponse, status: 200, level: 'warn', logText: '' },
    { name: 'unknown verdict', handler: jsonReply(200, '{"decision":"review"}'), reason: Reasons.InvalidResponse, status: 0, level: 'warn', logText: '' },
  ];

  for (const tc of cases) {
    const f = await createFixture(tc.handler);
    try {
      const d = await f.client.evaluateOtpSend({
        ip: TEST_IP,
        phone: TEST_PHONE,
        accountId: TEST_ACCOUNT,
        deviceId: TEST_DEVICE,
      });
      assert.equal(d.isAllowed(), true, tc.name);
      assert.equal(d.failOpen, true, tc.name);
      assert.equal(d.degraded, true, tc.name);
      assert.equal(d.decisionId, '', tc.name);
      assert.equal(d.failOpenReason, tc.reason, tc.name);
      assert.ok(d.error instanceof ArgusError, tc.name);
      assert.equal(d.error.statusCode, tc.status, tc.name);
      assert.equal(f.logs.count(tc.level, tc.logText), 1, `${tc.name} logs: ${f.logs.dump()}`);
      assertNoLeaks(d.error.message + f.logs.dump());
    } finally {
      await f.close();
    }
  }
});

test('evaluate enforces hard deadline race even when custom fetch ignores AbortSignal', async () => {
  let receivedSignal: AbortSignal | null | undefined;
  let receivedRedirect: RequestRedirect | undefined;

  const client = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      evalTimeoutMs: 60,
    },
    {
      logger: {},
      fetch: (_input, init) => {
        receivedSignal = init?.signal;
        receivedRedirect = init?.redirect;
        // Deliberately ignores init.signal and never resolves!
        return new Promise<Response>(() => {});
      },
    },
  );

  const started = Date.now();
  const decision = await client.evaluateOtpSend({ ip: TEST_IP });
  const elapsed = Date.now() - started;

  assert.equal(receivedRedirect, 'error');
  assert.equal(receivedSignal?.aborted, true);
  assert.equal(decision.isAllowed(), true);
  assert.equal(decision.failOpen, true);
  assert.equal(decision.failOpenReason, Reasons.TransportError);
  assert.ok(elapsed >= 45 && elapsed < 1_000, `hard timeout race took ${elapsed}ms`);
});

test('evaluate uses redirect: "error" and never follows redirects to another host', async () => {
  const leakedAuth: string[] = [];
  const target = new StubServer((req, res) => {
    leakedAuth.push(String(req.headers.authorization ?? ''));
    res.writeHead(200);
    res.end(ALLOW_BODY);
  });
  const targetUrl = await target.start();

  const f = await createFixture((_req, res) => {
    res.writeHead(307, { Location: `${targetUrl}/v1/evaluate` });
    res.end();
  });

  try {
    const decision = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(decision.failOpen, true);
    assert.equal(decision.isAllowed(), true);
    assert.equal(leakedAuth.length, 0, 'redirect must never be followed');
    assert.match(decision.error?.detail ?? '', /redirect/i);
  } finally {
    await f.close();
    await target.close();
  }
});

test('evaluate enforces 1 MiB response size cap without OOM', async () => {
  const oversized = `{"decision":"allow","pad":"${'a'.repeat(1024 * 1024 + 1024)}"}`;
  const f = await createFixture(jsonReply(200, oversized));
  try {
    const d = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(d.failOpen, true);
    assert.equal(d.isAllowed(), true);
    assert.equal(d.failOpenReason, Reasons.InvalidResponse);
  } finally {
    await f.close();
  }
});

test('evaluate sanitizes eventId and idempotencyKey with SHA-256 fallback', async () => {
  const long = 'x'.repeat(129);
  const cases: readonly [string, string, string, string, string][] = [
    ['plain', '', ' id-1 ', 'id-1', 'id-1'],
    ['max 128', '', long.slice(0, 128), long.slice(0, 128), long.slice(0, 128)],
    ['too long', '', long, sha256Hex(long), sha256Hex(long)],
    ['header injection', '', 'a\r\nX-Admin: 1', sha256Hex('a\r\nX-Admin: 1'), sha256Hex('a\r\nX-Admin: 1')],
    ['NUL', '', 'a\0b', sha256Hex('a\0b'), sha256Hex('a\0b')],
    ['non-ASCII header', '', 'caf\u00e9', 'caf\u00e9', sha256Hex('caf\u00e9')],
    ['prefixed', 'shop:', 'id-1', 'id-1', 'shop:id-1'],
    ['prefix pushes over 128', 'shop:', long.slice(0, 125), long.slice(0, 125), `shop:${sha256Hex(`shop:${long.slice(0, 125)}`)}`],
  ];

  for (const [name, prefix, raw, wantEventId, wantKey] of cases) {
    const f = await createFixture(jsonReply(200, ALLOW_BODY), { idempotencyKeyPrefix: prefix });
    try {
      const d = await f.client.evaluateOtpSend({ ip: TEST_IP, eventId: raw, idempotencyKey: raw });
      assert.equal(d.failOpen, false, name);
      const req = f.server.last();
      const parsed = assertStrictEvaluateBody(req.body);
      assert.equal(parsed.event_id, wantEventId, `${name}: event_id`);
      assert.equal(req.headers['idempotency-key'], wantKey, `${name}: Idempotency-Key`);
      assert.equal(req.headers['x-admin'], undefined, `${name}: header injection`);
    } finally {
      await f.close();
    }
  }
});

test('evaluate skips invalid IPs and unsupported event types without network calls', async () => {
  const f = await createFixture(jsonReply(200, ALLOW_BODY));
  try {
    for (const badIp of ['', '  ', '203.0.113.42:51234', '203.0.113', 'fe80::1%eth0', 'example.com', '203.0.113.42/24', '[2001:db8::1]']) {
      const d = await f.client.evaluateOtpSend({ ip: badIp });
      assert.equal(d.failOpen, true, `badIp=${badIp}`);
      assert.equal(d.failOpenReason, Reasons.InvalidIp, `badIp=${badIp}`);
    }
    const badEvent = await f.client.evaluate('otp.sned', { ip: TEST_IP });
    assert.equal(badEvent.failOpen, true);
    assert.equal(badEvent.failOpenReason, Reasons.InvalidEventType);
    assert.equal(f.server.count, 0);
  } finally {
    await f.close();
  }
});

test('evaluate survives disabled client, throwing normalizer, throwing logger, and caller cancellation', async () => {
  const disabled = new ArgusClient({ disabled: true });
  const dDisabled = await disabled.evaluateOtpSend({ ip: TEST_IP });
  assert.equal(dDisabled.isAllowed(), true);
  assert.equal(dDisabled.failOpen, true);
  assert.equal(dDisabled.failOpenReason, Reasons.Disabled);

  const f = await createFixture(
    jsonReply(200, ALLOW_BODY),
    {},
    {
      phoneNormalizer: {
        normalizePhone: () => {
          throw new Error(`boom ${TEST_PHONE}`);
        },
      },
      logger: {
        log: () => {
          throw new Error('broken logger');
        },
      },
    },
  );
  try {
    const d = await f.client.evaluateOtpSend({ ip: TEST_IP, phone: TEST_PHONE, accountId: TEST_ACCOUNT });
    assert.equal(d.failOpen, false);
    const body = assertStrictEvaluateBody(f.server.last().body);
    assert.deepEqual(body.entities, { account_hash: GOLDEN_ACCOUNT_HASH });

    // Caller AbortSignal cancellation
    const controller = new AbortController();
    controller.abort(new Error('client gone'));
    const canceled = await f.client.evaluateOtpSend({ ip: TEST_IP }, { signal: controller.signal });
    assert.equal(canceled.failOpen, true);
    assert.equal(canceled.failOpenReason, Reasons.Canceled);
  } finally {
    await f.close();
  }
});

test('readBoundedText honors AbortSignal, cancels response.body on timeout/cap breach, rejects oversized Content-Length, and bounds arrayBuffer fallback', async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown): void => {
    unhandled.push(reason);
  };
  process.on('unhandledRejection', onUnhandled);

  try {
    // 1. Signal-ignoring fetch with a hanging streaming body: timeout must cancel response.body.
    let streamCancelledOnTimeout = false;
    let bodyCancelSpyCalledOnTimeout = false;
    const timeoutClient = new ArgusClient(
      { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 50 },
      {
        logger: {},
        fetch: async () => {
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('{"decision":'));
            },
            cancel() {
              streamCancelledOnTimeout = true;
            },
          });
          const origCancel = stream.cancel.bind(stream);
          stream.cancel = (...args) => {
            bodyCancelSpyCalledOnTimeout = true;
            return origCancel(...args);
          };
          return new Response(stream, { status: 200, headers: { 'Content-Type': 'application/json' } });
        },
      },
    );
    const timeoutDecision = await timeoutClient.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(timeoutDecision.failOpen, true);
    assert.equal(timeoutDecision.failOpenReason, Reasons.TransportError);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(streamCancelledOnTimeout, true, 'underlying stream cancel() must fire on timeout');
    assert.equal(bodyCancelSpyCalledOnTimeout, true, 'response.body.cancel() must fire on timeout');

    // 2. Signal-ignoring fetch resolving AFTER timeout must still cancel its body on late resolution.
    let lateBodyCancelled = false;
    const lateClient = new ArgusClient(
      { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 30 },
      {
        logger: {},
        fetch: async () => {
          await new Promise((r) => setTimeout(r, 60));
          const stream = new ReadableStream<Uint8Array>({
            cancel() {
              lateBodyCancelled = true;
            },
          });
          return new Response(stream, { status: 200 });
        },
      },
    );
    const lateDecision = await lateClient.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(lateDecision.failOpenReason, Reasons.TransportError);
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(lateBodyCancelled, true, 'late-resolving fetch response body must be cancelled');

    // 3. Oversized Content-Length fails fast without reading stream chunks and cancels body.
    let pullCalled = false;
    let getReaderCalled = false;
    let contentLengthCancelled = false;
    const clClient = new ArgusClient(
      { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 500 },
      {
        logger: {},
        fetch: async () => {
          const stream = new ReadableStream<Uint8Array>(
            {
              pull() {
                pullCalled = true;
              },
              cancel() {
                contentLengthCancelled = true;
              },
            },
            { highWaterMark: 0 },
          );
          const origGetReader = stream.getReader.bind(stream);
          stream.getReader = ((...args: Parameters<typeof stream.getReader>) => {
            getReaderCalled = true;
            return origGetReader(...args);
          }) as typeof stream.getReader;
          return new Response(stream, {
            status: 200,
            headers: { 'Content-Length': String(2 * 1024 * 1024) },
          });
        },
      },
    );
    const clDecision = await clClient.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(clDecision.failOpenReason, Reasons.InvalidResponse);
    assert.equal(getReaderCalled, false, 'oversized Content-Length must reject before acquiring stream reader');
    assert.equal(pullCalled, false, 'oversized Content-Length must reject before reading body');
    assert.equal(contentLengthCancelled, true, 'oversized Content-Length must cancel response.body');

    // 4. Chunked cap breach invokes response.body.cancel() and swallows cancel rejections cleanly.
    let capBreachCancelCalled = false;
    const capClient = new ArgusClient(
      { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 500 },
      {
        logger: {},
        fetch: async () => {
          const chunk = new Uint8Array(600 * 1024);
          let sent = 0;
          const stream = new ReadableStream<Uint8Array>({
            pull(controller) {
              sent += 1;
              controller.enqueue(chunk);
              if (sent >= 3) {
                controller.close();
              }
            },
            cancel() {
              capBreachCancelCalled = true;
              return Promise.reject(new Error('cancel failed'));
            },
          });
          return new Response(stream, { status: 200 });
        },
      },
    );
    const capDecision = await capClient.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(capDecision.failOpenReason, Reasons.InvalidResponse);
    assert.equal(capBreachCancelCalled, true);

    // 5. arrayBuffer() fallback (no body.getReader) races abort signal and rejects > 1 MiB.
    const arrayBufTimeoutClient = new ArgusClient(
      { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 40 },
      {
        logger: {},
        fetch: async () =>
          ({
            status: 200,
            headers: new Headers(),
            body: null,
            arrayBuffer: () => new Promise<ArrayBuffer>(() => {}),
          }) as unknown as Response,
      },
    );
    const started = Date.now();
    const abTimeoutDecision = await arrayBufTimeoutClient.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(abTimeoutDecision.failOpenReason, Reasons.TransportError);
    assert.ok(Date.now() - started < 1_000);

    const arrayBufLargeClient = new ArgusClient(
      { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 500 },
      {
        logger: {},
        fetch: async () =>
          ({
            status: 200,
            headers: new Headers(),
            body: null,
            arrayBuffer: async () => new ArrayBuffer(1024 * 1024 + 16),
          }) as unknown as Response,
      },
    );
    const abLargeDecision = await arrayBufLargeClient.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(abLargeDecision.failOpenReason, Reasons.InvalidResponse);

    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(unhandled, [], 'no unhandled rejections during body cancellation');
  } finally {
    process.off('unhandledRejection', onUnhandled);
  }
});

test('Reasons exposes exact canonical cross-SDK fail-open reason constants plus http_<status>', async () => {
  assert.deepEqual(Reasons, {
    Disabled: 'disabled',
    InvalidIp: 'invalid_ip',
    InvalidEventType: 'invalid_event_type',
    MissingDecisionId: 'missing_decision_id',
    InvalidDecisionId: 'invalid_decision_id',
    BreakerOpen: 'breaker_open',
    Canceled: 'canceled',
    TransportError: 'transport_error',
    RateLimited: 'rate_limited',
    InvalidResponse: 'invalid_response',
    InternalError: 'internal_error',
  });
  assert.equal(Object.keys(Reasons).length, 11);

  const f = await createFixture(jsonReply(502, ''));
  try {
    const decision = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(decision.failOpen, true);
    assert.equal(decision.failOpenReason, 'http_502');
  } finally {
    await f.close();
  }
});
