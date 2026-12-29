import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createArgusMiddleware,
  extractExpressClientIp,
  recordOutcomeOnFinish,
  type ExpressResponseLike,
} from '../src/adapters/express.js';
import {
  createArgusPreHandler,
  extractFastifyClientIp,
  registerArgusShutdownHook,
  type FastifyRequestLike,
} from '../src/adapters/fastify.js';
import {
  ARGUS_CLIENT_TOKEN,
  ArgusService,
  createArgusAsyncProvider,
  createArgusProvider,
} from '../src/adapters/nestjs.js';
import { OutcomeTypes, type Decision } from '../src/index.js';
import {
  ACCEPTED_BODY,
  ALLOW_BODY,
  assertNoLeaks,
  createFixture,
  jsonReply,
  LogCollector,
  TEST_API_KEY,
  TEST_DECISION_ID,
  TEST_HMAC_SECRET,
  TEST_IP,
  TEST_PHONE,
} from './helpers.js';

test('Express adapter extracts IP, allows/blocks requests, and records outcome on finish', async () => {
  const f = await createFixture((req, res) => {
    if (req.url === '/v1/events') {
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(ACCEPTED_BODY);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ decision_id: TEST_DECISION_ID, decision: 'block' }));
  });

  try {
    assert.equal(
      extractExpressClientIp({ headers: { 'x-real-ip': ' 203.0.113.42 ' } }, { trustedHeader: 'x-real-ip' }),
      '203.0.113.42',
    );
    assert.equal(
      extractExpressClientIp({ headers: { 'cf-connecting-ip': ['203.0.113.42'] } }, { trustedHeader: 'cf-connecting-ip' }),
      '203.0.113.42',
    );
    // Multi-value / comma-separated headers must NOT trust spoofable left-most IP; fall back to req.ip.
    assert.equal(
      extractExpressClientIp(
        { ip: '198.51.100.7', headers: { 'x-forwarded-for': '192.0.2.99, 198.51.100.7' } },
        { trustedHeader: 'x-forwarded-for' },
      ),
      '198.51.100.7',
    );
    assert.equal(
      extractExpressClientIp(
        { ip: '198.51.100.7', headers: { 'x-real-ip': ['192.0.2.99', '198.51.100.7'] } },
        { trustedHeader: 'x-real-ip' },
      ),
      '198.51.100.7',
    );
    assert.equal(
      extractExpressClientIp(
        { socket: { remoteAddress: '198.51.100.8' }, headers: { 'x-forwarded-for': '192.0.2.99, 198.51.100.8' } },
        { trustedHeader: 'x-forwarded-for' },
      ),
      '198.51.100.8',
    );
    assert.equal(extractExpressClientIp({ ip: '::ffff:198.51.100.10', headers: {} }), '198.51.100.10');

    // Blocked request returns 429 by default.
    let statusCode = 0;
    let bodySent: unknown;
    let nextCalled = false;
    const finishListeners: (() => void)[] = [];
    const res: ExpressResponseLike = {
      locals: {},
      status(code: number) {
        statusCode = code;
        return this;
      },
      json(body: unknown) {
        bodySent = body;
        return this;
      },
      once(_event: 'finish', listener: () => void) {
        finishListeners.push(listener);
      },
    };

    const mw = createArgusMiddleware(f.client, {
      extractInput: (req) => ({ ip: extractExpressClientIp(req) }),
    });

    await new Promise<void>((resolve) => {
      mw({ ip: TEST_IP, headers: {} }, { ...res, json: (b) => { bodySent = b; resolve(); } }, () => {
        nextCalled = true;
        resolve();
      });
    });

    assert.equal(nextCalled, false);
    assert.equal(statusCode, 429);
    assert.deepEqual(bodySent, { error: 'Too many requests' });

    // Allowed request attaches decision to res.locals and calls next().
    f.server.respond(jsonReply(200, ALLOW_BODY));
    const allowRes: ExpressResponseLike = {
      locals: {},
      status() { return this; },
      json() { return this; },
      once(_event: 'finish', listener: () => void) {
        finishListeners.push(listener);
      },
    };
    await new Promise<void>((resolve) => {
      mw({ ip: TEST_IP, headers: {} }, allowRes, () => {
        nextCalled = true;
        resolve();
      });
    });
    assert.equal(nextCalled, true);
    const attached = allowRes.locals.argusDecision as Decision;
    assert.equal(attached.isAllowed(), true);

    // recordOutcomeOnFinish fires when finish event triggers.
    f.server.respond(jsonReply(202, ACCEPTED_BODY));
    recordOutcomeOnFinish(f.client, allowRes, () => ({
      decisionId: TEST_DECISION_ID,
      type: OutcomeTypes.OtpVerify,
    }));
    for (const fn of finishListeners) {
      fn();
    }
    await f.client.shutdown(2_000);
    assert.equal(f.server.last().url, '/v1/events');
  } finally {
    await f.close();
  }
});

test('Fastify adapter evaluates in preHandler and registers onClose shutdown hook', async () => {
  const f = await createFixture(jsonReply(200, ALLOW_BODY));
  try {
    assert.equal(
      extractFastifyClientIp({ ip: '2001:DB8::1', headers: {} }),
      '2001:db8::1',
    );
    assert.equal(
      extractFastifyClientIp({ headers: { 'cf-connecting-ip': ' 203.0.113.42 ' } }, { trustedHeader: 'cf-connecting-ip' }),
      '203.0.113.42',
    );
    // Multi-value / comma-separated headers must NOT trust spoofable left-most IP; fall back to request.ip.
    assert.equal(
      extractFastifyClientIp(
        { ip: '198.51.100.7', headers: { 'x-forwarded-for': '192.0.2.99, 198.51.100.7' } },
        { trustedHeader: 'x-forwarded-for' },
      ),
      '198.51.100.7',
    );
    assert.equal(
      extractFastifyClientIp(
        { ip: '198.51.100.7', headers: { 'x-real-ip': ['192.0.2.99', '198.51.100.7'] } },
        { trustedHeader: 'x-real-ip' },
      ),
      '198.51.100.7',
    );

    const preHandler = createArgusPreHandler(f.client, {
      extractInput: (req) => ({ ip: extractFastifyClientIp(req) }),
    });

    let sentStatus = 0;
    let sentPayload: unknown;
    const reply = {
      code(code: number) {
        sentStatus = code;
        return this;
      },
      send(payload?: unknown) {
        sentPayload = payload;
        return this;
      },
    };

    const req: FastifyRequestLike = { ip: TEST_IP, headers: {} };
    await preHandler(req, reply);
    assert.equal(req.argusDecision?.isAllowed(), true);
    assert.equal(sentStatus, 0);

    // Block verdict sends 429.
    f.server.respond(jsonReply(200, JSON.stringify({ decision_id: TEST_DECISION_ID, decision: 'block' })));
    const blockedReq: FastifyRequestLike = { ip: TEST_IP, headers: {} };
    await preHandler(blockedReq, reply);
    assert.equal(blockedReq.argusDecision?.isBlocked(), true);
    assert.equal(sentStatus, 429);
    assert.deepEqual(sentPayload, { error: 'Too many requests' });

    // onClose hook drains client.shutdown().
    const hooks: (() => Promise<void> | void)[] = [];
    registerArgusShutdownHook(
      {
        addHook(_name, hook) {
          hooks.push(hook);
        },
      },
      f.client,
      1_000,
    );
    assert.equal(hooks.length, 1);
    await hooks[0]!();
    // After shutdown, recordOutcomeAsync returns false.
    assert.equal(
      f.client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }),
      false,
    );
  } finally {
    await f.close();
  }
});

test('NestJS ArgusService delegates calls and calls client.shutdown() in onModuleDestroy()', async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });

  const f = await createFixture(async (req, res) => {
    if (req.url === '/v1/events') {
      await gate;
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(ACCEPTED_BODY);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(ALLOW_BODY);
  });

  try {
    const provider = createArgusProvider(
      {
        baseUrl: f.server.url,
        apiKey: TEST_API_KEY,
        hmacSecret: TEST_HMAC_SECRET,
      },
      { logger: {}, shutdownTimeoutMs: 2_000 },
      ARGUS_CLIENT_TOKEN,
    );
    assert.equal(provider.provide, ARGUS_CLIENT_TOKEN);
    const service = await provider.useFactory();
    assert.ok(service instanceof ArgusService);

    const decision = await service.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(decision.isAllowed(), true);

    assert.equal(
      service.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }),
      true,
    );

    const destroyPromise = service.onModuleDestroy();
    release();
    await destroyPromise;

    // Async outcome was drained before onModuleDestroy resolved, and new async calls are rejected.
    assert.equal(f.server.last().url, '/v1/events');
    assert.equal(
      service.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }),
      false,
    );

    // Async provider helper works cleanly.
    const asyncProvider = createArgusAsyncProvider(
      (cfg: { apiKey: string; hmacSecret: string }) => ({ config: { ...cfg, disabled: true } }),
      ['CONFIG'],
    );
    const disabledService = await asyncProvider.useFactory({ apiKey: '', hmacSecret: '' });
    assert.equal(disabledService.getConfig().disabled, true);
    await disabledService.onModuleDestroy();
  } finally {
    await f.close();
  }
});

test('Express and Fastify adapters never turn a block decision into allow when onBlock throws', async () => {
  const f = await createFixture(
    jsonReply(200, JSON.stringify({ decision_id: TEST_DECISION_ID, decision: 'block' })),
  );

  try {
    const boom = new Error('block handler exploded');

    // Express: sync throw in onBlock must call next(err), NEVER next() without error.
    const expressSyncMw = createArgusMiddleware(f.client, {
      extractInput: (req) => ({ ip: extractExpressClientIp(req) }),
      onBlock: () => {
        throw boom;
      },
    });
    const syncNextArg = await new Promise<unknown>((resolve) => {
      expressSyncMw(
        { ip: TEST_IP, headers: {} },
        { locals: {}, status() { return this; }, json() { return this; } },
        (err?: unknown) => resolve(err),
      );
    });
    assert.equal(syncNextArg, boom);

    // Express: async rejection in onBlock must also call next(err), NEVER next().
    const expressAsyncMw = createArgusMiddleware(f.client, {
      extractInput: (req) => ({ ip: extractExpressClientIp(req) }),
      onBlock: async () => {
        throw boom;
      },
    });
    const asyncNextArg = await new Promise<unknown>((resolve) => {
      expressAsyncMw(
        { ip: TEST_IP, headers: {} },
        { locals: {}, status() { return this; }, json() { return this; } },
        (err?: unknown) => resolve(err),
      );
    });
    assert.equal(asyncNextArg, boom);

    // Express: throwing inside extractInput still fails open (calls next() with no error).
    const expressExtractErrMw = createArgusMiddleware(f.client, {
      extractInput: () => {
        throw new Error('bad body');
      },
    });
    const extractNextArg = await new Promise<unknown>((resolve) => {
      expressExtractErrMw(
        { ip: TEST_IP, headers: {} },
        { locals: {}, status() { return this; }, json() { return this; } },
        (err?: unknown) => resolve(err),
      );
    });
    assert.equal(extractNextArg, undefined);

    // Fastify: throwing/rejecting in onBlock must reject the preHandler (aborting route handler).
    const fastifyPreHandler = createArgusPreHandler(f.client, {
      extractInput: (req) => ({ ip: extractFastifyClientIp(req) }),
      onBlock: () => {
        throw boom;
      },
    });
    const reply = {
      code() { return this; },
      send() { return this; },
    };
    await assert.rejects(() => fastifyPreHandler({ ip: TEST_IP, headers: {} }, reply), (err) => err === boom);

    // Fastify: throwing inside extractInput still fails open (resolves without error).
    const fastifyExtractErrPreHandler = createArgusPreHandler(f.client, {
      extractInput: () => {
        throw new Error('bad body');
      },
    });
    await fastifyExtractErrPreHandler({ ip: TEST_IP, headers: {} }, reply);
  } finally {
    await f.close();
  }
});

test('Express and Fastify adapters safely log/expose extractInput errors, guard Express next(), and catch getOutcome() throws', async () => {
  const unhandled: unknown[] = [];
  const onUnhandled = (reason: unknown): void => {
    unhandled.push(reason);
  };
  process.on('unhandledRejection', onUnhandled);

  const f = await createFixture(
    jsonReply(200, JSON.stringify({ decision_id: TEST_DECISION_ID, decision: 'challenge' })),
  );

  try {
    // 1. Express extractInput error: logs redacted warning, calls onExtractError with redacted Error, fails open.
    const expressHookErrors: Error[] = [];
    const customLogs = new LogCollector();
    const expressExtractMw = createArgusMiddleware(f.client, {
      logger: customLogs,
      extractInput: () => {
        throw new Error(`extract failed for ${TEST_PHONE} key=${TEST_API_KEY}`);
      },
      onExtractError: (err) => {
        expressHookErrors.push(err);
        throw new Error('hook threw too');
      },
    });
    const nextArg = await new Promise<unknown>((resolve) => {
      expressExtractMw(
        { ip: TEST_IP, headers: {} },
        { locals: {}, status() { return this; }, json() { return this; } },
        (err?: unknown) => resolve(err),
      );
    });
    assert.equal(nextArg, undefined);
    assert.equal(expressHookErrors.length, 1);
    assertNoLeaks(expressHookErrors[0]!.message);
    assert.equal(customLogs.count('error', 'extractInput threw'), 1);
    assertNoLeaks(customLogs.dump());

    // Rate-limiting suppresses repeated extractInput log spam while still invoking onExtractError and failing open.
    const nextArgRepeat = await new Promise<unknown>((resolve) => {
      expressExtractMw(
        { ip: TEST_IP, headers: {} },
        { locals: {}, status() { return this; }, json() { return this; } },
        (err?: unknown) => resolve(err),
      );
    });
    assert.equal(nextArgRepeat, undefined);
    assert.equal(expressHookErrors.length, 2);
    assert.equal(customLogs.count('error', 'extractInput threw'), 1);

    // 2. Fastify extractInput error: logs redacted error to client logger, calls onExtractError, fails open.
    const fastifyHookErrors: Error[] = [];
    const fastifyExtractPre = createArgusPreHandler(f.client, {
      extractInput: async () => {
        throw new Error(`fastify extract ${TEST_PHONE} ${TEST_HMAC_SECRET}`);
      },
      onExtractError: async (err) => {
        fastifyHookErrors.push(err);
        throw new Error('async hook rejected');
      },
    });
    await fastifyExtractPre(
      { ip: TEST_IP, headers: {} },
      { code() { return this; }, send() { return this; } },
    );
    assert.equal(fastifyHookErrors.length, 1);
    assertNoLeaks(fastifyHookErrors[0]!.message);
    assert.equal(f.logs.count('error', 'extractInput threw'), 1);
    assertNoLeaks(f.logs.dump());

    const waitUntil = async (predicate: () => boolean, description: string, timeoutMs = 2_000): Promise<void> => {
      const deadline = Date.now() + timeoutMs;
      while (!predicate()) {
        if (Date.now() >= deadline) {
          assert.fail(`timed out after ${timeoutMs}ms waiting for: ${description}`);
        }
        await new Promise((r) => setTimeout(r, 5));
      }
    };

    // 3. Express onChallenge calling next() twice or throwing after next(): underlying next() must be called ONCE.
    let challengeNextCalls = 0;
    const challengeNextArgs: unknown[] = [];
    const challengeMw = createArgusMiddleware(f.client, {
      extractInput: (req) => ({ ip: extractExpressClientIp(req) }),
      onChallenge: (_req, _res, next) => {
        next();
        next();
        throw new Error('exploded after next()');
      },
    });
    challengeMw(
      { ip: TEST_IP, headers: {} },
      { locals: {}, status() { return this; }, json() { return this; } },
      (err?: unknown) => {
        challengeNextCalls += 1;
        challengeNextArgs.push(err);
      },
    );
    await waitUntil(
      () => challengeNextCalls >= 1 && f.logs.count('error', 'after next() was already called') >= 1,
      'Express onChallenge single next() and post-next error log',
    );
    assert.equal(challengeNextCalls, 1, 'next() must not be double-invoked by double call or throw after next()');
    assert.deepEqual(challengeNextArgs, [undefined]);
    assert.equal(f.logs.count('error', 'after next() was already called'), 1);

    // 4. Express synchronous next() throwing: caught without unhandled rejection and logged at error level.
    f.server.respond(jsonReply(200, ALLOW_BODY));
    const allowMw = createArgusMiddleware(f.client, {
      extractInput: (req) => ({ ip: extractExpressClientIp(req) }),
    });
    let syncThrowCalled = false;
    allowMw(
      { ip: TEST_IP, headers: {} },
      { locals: {}, status() { return this; }, json() { return this; } },
      () => {
        syncThrowCalled = true;
        throw new Error(`next boom ${TEST_API_KEY}`);
      },
    );
    await waitUntil(
      () => syncThrowCalled && f.logs.count('error', 'next() threw synchronously') >= 1,
      'Express synchronous next() throw log',
    );
    assert.equal(syncThrowCalled, true);
    assert.equal(f.logs.count('error', 'next() threw synchronously'), 1);
    assertNoLeaks(f.logs.dump());

    // 5. recordOutcomeOnFinish wraps throwing getOutcome() in BOTH res.once and fallback (no res.once) paths.
    const finishListeners: (() => void)[] = [];
    const resWithOnce: ExpressResponseLike = {
      locals: {},
      status() { return this; },
      json() { return this; },
      once(_ev, fn) {
        finishListeners.push(fn);
      },
    };
    assert.doesNotThrow(() => {
      recordOutcomeOnFinish(f.client, resWithOnce, () => {
        throw new Error(`finish boom ${TEST_PHONE}`);
      });
    });
    assert.doesNotThrow(() => {
      for (const fn of finishListeners) {
        fn();
      }
    });
    assert.equal(f.logs.count('error', 'getOutcome threw'), 1);

    // Second throw on the same client within 10s is caught and rate-limited.
    const resWithoutOnce: ExpressResponseLike = {
      locals: {},
      status() { return this; },
      json() { return this; },
    };
    assert.doesNotThrow(() => {
      recordOutcomeOnFinish(f.client, resWithoutOnce, () => {
        throw new Error(`fallback boom ${TEST_API_KEY}`);
      });
    });
    assert.equal(f.logs.count('error', 'getOutcome threw'), 1);
    assertNoLeaks(f.logs.dump());

    // Fallback (no res.once) path logs at error level on a fresh client.
    const f2 = await createFixture(jsonReply(200, ALLOW_BODY));
    try {
      assert.doesNotThrow(() => {
        recordOutcomeOnFinish(f2.client, resWithoutOnce, () => {
          throw new Error(`fallback boom ${TEST_API_KEY}`);
        });
      });
      assert.equal(f2.logs.count('error', 'getOutcome threw'), 1);
      assertNoLeaks(f2.logs.dump());
    } finally {
      await f2.close();
    }

    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(unhandled, [], 'adapter error paths must produce zero unhandled rejections');
  } finally {
    process.off('unhandledRejection', onUnhandled);
    await f.close();
  }
});

test('Express and Fastify extractInput error logs redact formatted phones, underscore arg_* tokens, and C1/Cf split tokens while preserving safe metadata', async () => {
  const f = await createFixture(jsonReply(200, ALLOW_BODY));
  try {
    const safeUuid = '019b1234-5678-7abc-8def-012345678901';
    const safeTimestamp = '2026-12-29T12:00:00Z';
    const expressLogs = new LogCollector();
    const expressErrors: Error[] = [];

    const expressMw = createArgusMiddleware(f.client, {
      logger: expressLogs,
      extractInput: () => {
        throw new Error(
          `bad phone +1 (415) 555-2671 dot=+7.999.123.4567 dash=8-999-123-45-67 tok=prefix_arg_live_0123456789abcdef split=arg_live_\u200B0123456789abcdef bidi=\u202E\u009B31m ip=${TEST_IP} ts=${safeTimestamp}`,
        );
      },
      onExtractError: (err) => {
        expressErrors.push(err);
      },
    });

    const expressNextArg = await new Promise<unknown>((resolve) => {
      expressMw(
        { ip: TEST_IP, headers: {} },
        { locals: {}, status() { return this; }, json() { return this; } },
        (err?: unknown) => resolve(err),
      );
    });
    assert.equal(expressNextArg, undefined, 'Express extractInput error must stay fail-open');
    assert.equal(expressErrors.length, 1);

    const expressCombined = `${expressErrors[0]!.message}\n${expressLogs.dump()}`;
    for (const leaked of [
      '+1 (415) 555-2671',
      '415',
      '2671',
      '+7.999.123.4567',
      '8-999-123-45-67',
      'arg_live_0123456789abcdef',
      '0123456789abcdef',
      '\u200B',
      '\u202E',
      '\u009B',
    ]) {
      assert.equal(expressCombined.includes(leaked), false, `Express extractInput leaked ${JSON.stringify(leaked)}`);
    }
    assert.ok(expressCombined.includes(TEST_IP), 'documentary IPv4 must not be over-redacted');
    assert.ok(expressCombined.includes(safeTimestamp), 'ISO timestamp must not be over-redacted');

    const fastifyLogs = new LogCollector();
    const fastifyErrors: Error[] = [];
    const fastifyPre = createArgusPreHandler(f.client, {
      logger: fastifyLogs,
      extractInput: async () => {
        throw new Error(
          `fastify phone +7 999 123-45-67 ref-6281200000123 tok=prefix_arg_live_9876543210fedcba split=+7\u202E999\u009B7654321 id=${safeUuid}`,
        );
      },
      onExtractError: (err) => {
        fastifyErrors.push(err);
      },
    });

    await fastifyPre(
      { ip: TEST_IP, headers: {} },
      { code() { return this; }, send() { return this; } },
    );
    assert.equal(fastifyErrors.length, 1);

    const fastifyCombined = `${fastifyErrors[0]!.message}\n${fastifyLogs.dump()}`;
    for (const leaked of [
      '+7 999 123-45-67',
      '6281200000123',
      'arg_live_9876543210fedcba',
      '9876543210fedcba',
      '7654321',
      '\u202E',
      '\u009B',
    ]) {
      assert.equal(fastifyCombined.includes(leaked), false, `Fastify extractInput leaked ${JSON.stringify(leaked)}`);
    }
    assert.ok(fastifyCombined.includes(safeUuid), 'UUIDv7 must not be over-redacted');
  } finally {
    await f.close();
  }
});
