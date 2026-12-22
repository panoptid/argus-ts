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
  createFixture,
  jsonReply,
  TEST_API_KEY,
  TEST_DECISION_ID,
  TEST_HMAC_SECRET,
  TEST_IP,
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
