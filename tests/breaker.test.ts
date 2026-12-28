import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import {
  ArgusClient,
  ArgusError,
  breakerKey,
  breakerNamespace,
  DEFAULT_BREAKER_MAX_RETRY_AFTER_MS,
  DEFAULT_BREAKER_OPEN_DURATION_MS,
  MAX_BREAKER_OPEN_DURATION_MS,
  MemoryBreakerStore,
  Reasons,
  ROUTE_EVALUATE,
  type BreakerState,
  type BreakerStore,
} from '../src/index.js';
import {
  ACCEPTED_BODY,
  ALLOW_BODY,
  createFixture,
  FakeClock,
  jsonReply,
  LogCollector,
  StubServer,
  TEST_API_KEY,
  TEST_DECISION_ID,
  TEST_HMAC_SECRET,
  TEST_IP,
} from './helpers.js';

test('breakerKey matches Go/PHP namespace SHA-256(baseUrl + "\\n" + apiKey)[:24]', () => {
  const baseUrl = 'https://api.panoptid.online';
  const apiKey = TEST_API_KEY;
  const expectedNs = createHash('sha256').update(`${baseUrl}\n${apiKey}`, 'utf8').digest('hex').slice(0, 24);

  assert.equal(breakerNamespace(baseUrl, apiKey), expectedNs);
  assert.equal(breakerKey(baseUrl, apiKey, ROUTE_EVALUATE), `argus:breaker:${expectedNs}:evaluate`);
  assert.notEqual(breakerNamespace(baseUrl, 'key-a'), breakerNamespace(baseUrl, 'key-b'));
});

test('circuit breaker isolates evaluate, events, and netintel routes', async () => {
  const f = await createFixture((req, res) => {
    if (req.url === '/v1/evaluate') {
      res.writeHead(503);
      res.end();
      return;
    }
    if (req.url === '/v1/events') {
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(ACCEPTED_BODY);
      return;
    }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ip: TEST_IP, degraded_signals: [] }));
  });

  try {
    for (let i = 0; i < 5; i += 1) {
      const d = await f.client.evaluateOtpSend({ ip: TEST_IP });
      assert.equal(d.failOpenReason, 'http_503');
      // Healthy calls on other routes do NOT reset evaluate's failure counter.
      const ev = await f.client.recordOtpVerify(TEST_DECISION_ID);
      assert.equal(ev.accepted, true);
      const intel = await f.client.netIntel(TEST_IP);
      assert.equal(intel.ip, TEST_IP);
    }

    const skipped = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(skipped.failOpenReason, Reasons.BreakerOpen);

    // Other routes remain completely open for traffic.
    assert.equal((await f.client.recordOtpVerify(TEST_DECISION_ID)).accepted, true);
    assert.equal((await f.client.netIntel(TEST_IP)).ip, TEST_IP);
  } finally {
    await f.close();
  }
});

test('circuit breaker opens after consecutive failures, probes half-open, and closes on recovery', async () => {
  const f = await createFixture(jsonReply(503, ''));
  try {
    for (let i = 0; i < 5; i += 1) {
      const d = await f.client.evaluateOtpSend({ ip: TEST_IP });
      assert.equal(d.failOpenReason, 'http_503');
    }
    const beforeSkip = f.server.count;
    const s1 = await f.client.evaluateOtpSend({ ip: TEST_IP });
    const s2 = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(s1.failOpenReason, Reasons.BreakerOpen);
    assert.equal(s2.failOpenReason, Reasons.BreakerOpen);
    assert.equal(f.server.count, beforeSkip);
    assert.equal(f.logs.count('warn', 'circuit breaker is open'), 1);

    // Just before open duration expires: still open.
    f.clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS - 1_000);
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);

    // At open duration: half-open probe succeeds and closes breaker.
    f.server.respond(jsonReply(200, ALLOW_BODY));
    f.clock.advance(1_000);
    const recovered = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(recovered.failOpen, false);
    assert.equal(f.logs.count('info', 'circuit breaker closed'), 1);

    // Closed for good: requires full threshold again.
    f.server.respond(jsonReply(503, ''));
    for (let i = 0; i < 5; i += 1) {
      assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
    }
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  } finally {
    await f.close();
  }
});

test('breakerMisconfigurationThreshold opens breaker after repeated 401/403/404 and logs error every time', async () => {
  for (const status of [401, 403, 404]) {
    const f = await createFixture(jsonReply(status, ''));
    try {
      const r1 = await f.client.evaluateOtpSend({ ip: TEST_IP });
      const r2 = await f.client.evaluateOtpSend({ ip: TEST_IP });
      const r3 = await f.client.evaluateOtpSend({ ip: TEST_IP });

      assert.equal(r1.failOpenReason, `http_${status}`);
      assert.equal(r2.failOpenReason, `http_${status}`);
      assert.equal(r3.failOpenReason, Reasons.BreakerOpen);
      assert.equal(f.server.count, 2);
      assert.equal(f.logs.count('error', 'MISCONFIGURATION'), 2);
    } finally {
      await f.close();
    }
  }
});

test('429 Retry-After honours delta seconds and HTTP-date, capped by breakerMaxRetryAfterMs', async () => {
  const baseNow = Date.UTC(2026, 11, 20, 12, 0, 0);
  const cases: readonly { name: string; header: string; wantMs: number; capMs?: number }[] = [
    { name: 'delta seconds', header: '20', wantMs: 20_000 },
    { name: 'HTTP date', header: new Date(baseNow + 25_000).toUTCString(), wantMs: 25_000 },
    { name: 'absent defaults to 1s', header: '', wantMs: 1_000 },
    { name: 'above default 30s cap', header: '90', wantMs: DEFAULT_BREAKER_MAX_RETRY_AFTER_MS },
    { name: 'custom 2m cap', header: '90', wantMs: 90_000, capMs: 120_000 },
    { name: 'hard 5m cap', header: '86400', wantMs: 300_000, capMs: 3_600_000 },
  ];

  for (const tc of cases) {
    const f = await createFixture(
      jsonReply(429, '', tc.header ? { 'Retry-After': tc.header } : {}),
      tc.capMs ? { breakerMaxRetryAfterMs: tc.capMs } : {},
    );
    try {
      assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.RateLimited, tc.name);
      f.server.respond(jsonReply(200, ALLOW_BODY));
      f.clock.advance(tc.wantMs - 1);
      assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen, tc.name);
      f.clock.advance(1);
      assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpen, false, tc.name);
    } finally {
      await f.close();
    }
  }
});

test('store-read open period is capped at 1 hour to protect against corrupt cache entries', async () => {
  const clock = new FakeClock();
  let dynamicLoadCalls = 0;
  const corruptStore: BreakerStore = {
    load: async () => {
      dynamicLoadCalls += 1;
      return { failures: 5, openUntilMs: clock.now() + 24 * 3_600_000 };
    },
    addFailure: async () => 5,
    clearFailures: async () => {},
    open: async () => {},
  };

  const f = await createFixture(jsonReply(200, ALLOW_BODY), {}, { breakerStore: corruptStore, clock });
  try {
    // Initially open because store says openUntilMs is in the future.
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    assert.equal(dynamicLoadCalls, 1);

    // Advance by 59m59s: still open via cached #local state with zero extra store.load() or warn spam.
    clock.advance(MAX_BREAKER_OPEN_DURATION_MS - 1_000);
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    assert.equal(dynamicLoadCalls, 1);
    assert.equal(f.logs.count('warn', 'circuit breaker is open'), 1);
  } finally {
    await f.close();
  }

  const fixedClock = new FakeClock();
  const farFutureMs = fixedClock.now() + 24 * 3_600_000;
  let fixedLoadCalls = 0;
  let clearCalls = 0;
  const fixedCorruptStore: BreakerStore = {
    load: async () => {
      fixedLoadCalls += 1;
      return { failures: 5, openUntilMs: farFutureMs };
    },
    addFailure: async () => 5,
    clearFailures: async () => {
      clearCalls += 1;
    },
    open: async () => {},
  };
  const f2 = await createFixture(jsonReply(200, ALLOW_BODY), {}, { breakerStore: fixedCorruptStore, clock: fixedClock });
  try {
    // Open at t=0: observed once from shared store and cached clamped to t0 + 1h in #local.
    assert.equal((await f2.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    assert.equal(fixedLoadCalls, 1);
    assert.equal(f2.logs.count('warn', 'circuit breaker is open'), 1);

    // Subsequent calls during the 1h window hit #local directly without spamming store.load() or warn logs.
    for (const stepMs of [1_000, 10 * 60_000, 20 * 60_000, 29 * 60_000 + 58_000]) {
      fixedClock.advance(stepMs);
      assert.equal((await f2.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    }
    assert.equal(fixedLoadCalls, 1, 'open breaker must short-circuit locally without spamming store.load()');
    assert.equal(f2.logs.count('warn', 'circuit breaker is open'), 1, 'open breaker must not spam warn logs');
    assert.equal(f2.server.count, 0);

    // Advancing past 1 hour: breaker probes Argus instead of sliding 1h forward forever, and recovers!
    fixedClock.advance(1_000);
    const recovered = await f2.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(recovered.failOpen, false);
    assert.equal(f2.server.count, 1);
    assert.equal(fixedLoadCalls, 2);
    assert.equal(clearCalls, 1);
    assert.equal(f2.logs.count('info', 'circuit breaker closed'), 1);

    // Verify MemoryBreakerStore also caps stored openUntilMs at 1h:
    const mem = new MemoryBreakerStore(fixedClock);
    const nextFarFuture = fixedClock.now() + 24 * 3_600_000;
    await mem.open('k', { failures: 5, openUntilMs: nextFarFuture }, 24 * 3_600_000);
    const loaded = await mem.load('k');
    assert.equal(loaded.openUntilMs, fixedClock.now() + MAX_BREAKER_OPEN_DURATION_MS);
    fixedClock.advance(MAX_BREAKER_OPEN_DURATION_MS);
    const afterHour = await mem.load('k');
    assert.ok(fixedClock.now() >= afterHour.openUntilMs);
  } finally {
    await f2.close();
  }
});

test('shared BreakerStore shares failure counts across clients while isolating different API keys', async () => {
  const clock = new FakeClock();
  const store = new MemoryBreakerStore(clock);
  const server = new StubServer(jsonReply(503, ''));
  const url = await server.start();

  const makeClient = (apiKey: string) =>
    new ArgusClient(
      { baseUrl: url, apiKey, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 5_000 },
      { breakerStore: store, clock, logger: new LogCollector() },
    );

  const a = makeClient('key-a-12345');
  const b = makeClient('key-a-12345');
  const other = makeClient('key-b-99999');

  try {
    for (let i = 0; i < 3; i += 1) {
      assert.equal((await a.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
    }
    for (let i = 0; i < 2; i += 1) {
      assert.equal((await b.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
    }
    // Shared threshold (5) reached across a + b!
    assert.equal((await a.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    assert.equal((await b.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    // Different API key has its own isolated namespace.
    assert.equal((await other.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
  } finally {
    await server.close();
  }
});

test('hung BreakerStore hits 50ms timeout race, enters 5s cooldown, and falls back to local breaker', async () => {
  let entered = 0;
  let releaseAll: (() => void)[] = [];
  const hungStore: BreakerStore = {
    load: () => {
      entered += 1;
      return new Promise<BreakerState>((resolve) => {
        releaseAll.push(() => resolve({ failures: 0, openUntilMs: 0 }));
      });
    },
    addFailure: () => {
      entered += 1;
      return new Promise<number>((resolve) => {
        releaseAll.push(() => resolve(1));
      });
    },
    clearFailures: () => {
      entered += 1;
      return new Promise<void>((resolve) => {
        releaseAll.push(resolve);
      });
    },
    open: () => {
      entered += 1;
      return new Promise<void>((resolve) => {
        releaseAll.push(resolve);
      });
    },
  };

  const f = await createFixture(
    jsonReply(200, ALLOW_BODY),
    { evalTimeoutMs: 2_000, breakerFailureThreshold: 2 },
    { breakerStore: hungStore },
  );

  try {
    // 1st call waits at most 50ms for hung store, then succeeds against Argus.
    const started = Date.now();
    const d1 = await f.client.evaluateOtpSend({ ip: TEST_IP });
    const elapsed1 = Date.now() - started;
    assert.equal(d1.failOpen, false);
    assert.ok(elapsed1 < 1_500, `hung store stalled call for ${elapsed1}ms`);
    assert.equal(entered, 1);

    // Subsequent calls during 5s cooldown skip the hung store completely!
    const fastStart = Date.now();
    for (let i = 0; i < 5; i += 1) {
      assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpen, false);
    }
    assert.equal(entered, 1);
    assert.ok(Date.now() - fastStart < 1_500);
    assert.equal(f.logs.count('warn', 'breaker store failed'), 1);

    // Local memory breaker still works during store outage!
    f.server.respond(jsonReply(503, ''));
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);

    // Advance 5s cooldown + breaker open period: one probe retries the store.
    f.server.respond(jsonReply(200, ALLOW_BODY));
    f.clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
    const afterCooldown = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(afterCooldown.failOpen, false);
    assert.ok(entered >= 2);
  } finally {
    for (const r of releaseAll) {
      r();
    }
    releaseAll = [];
    await f.close();
  }
});

test('netIntel errors throw ArgusError with route-scoped breaker', async () => {
  const f = await createFixture(jsonReply(503, ''), { breakerFailureThreshold: 1 });
  try {
    await assert.rejects(
      () => f.client.netIntel(TEST_IP),
      (err: unknown) => err instanceof ArgusError && err.op === 'netintel' && err.reason === 'http_503',
    );
    await assert.rejects(
      () => f.client.netIntel(TEST_IP),
      (err: unknown) => err instanceof ArgusError && err.reason === Reasons.BreakerOpen,
    );
  } finally {
    await f.close();
  }
});

test('already-aborted caller signal does not consume shared BreakerStore post-cooldown probe slot', async () => {
  let loadCalls = 0;
  let shouldFail = true;
  const flakyStore: BreakerStore = {
    load: async () => {
      loadCalls += 1;
      if (shouldFail) {
        throw new Error('store unavailable');
      }
      return { failures: 0, openUntilMs: 0 };
    },
    addFailure: async () => 1,
    clearFailures: async () => {},
    open: async () => {},
  };

  const f = await createFixture(jsonReply(200, ALLOW_BODY), {}, { breakerStore: flakyStore });
  try {
    // 1st call trips store cooldown.
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpen, false);
    assert.equal(loadCalls, 1);

    // Advance past 5s store cooldown so the next usable check would grant the single probe slot.
    shouldFail = false;
    f.clock.advance(5_000);

    // An already-aborted caller must NOT consume that probe slot.
    const ac = new AbortController();
    ac.abort(new Error('already canceled'));
    const aborted = await f.client.evaluateOtpSend({ ip: TEST_IP }, { signal: ac.signal });
    assert.equal(aborted.failOpenReason, Reasons.Canceled);
    assert.equal(loadCalls, 1);

    // Next healthy caller gets the probe slot and recovers the shared store immediately.
    const healthy = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(healthy.failOpen, false);
    assert.equal(loadCalls, 2);
  } finally {
    await f.close();
  }
});

test('SharedBreakerStore triggers cooldown on short effectiveWaitMs timeouts (<50ms) and late resolution does not clear it', async () => {
  let loadCalls = 0;
  let storeDelayMs = 30;
  let lateResolveDone!: () => void;
  const lateResolved = new Promise<void>((resolve) => {
    lateResolveDone = resolve;
  });

  const slowStore: BreakerStore = {
    load: async () => {
      loadCalls += 1;
      const delay = storeDelayMs;
      if (delay > 0) {
        await new Promise<void>((resolve) => setTimeout(resolve, delay));
        if (loadCalls === 1) {
          lateResolveDone();
        }
      }
      return { failures: 0, openUntilMs: 0 };
    },
    addFailure: async () => 1,
    clearFailures: async () => {},
    open: async () => {},
  };

  // evalTimeoutMs = 40 -> storeWaitMs = floor(40 / 4) = 10ms (< 50ms), while store takes 30ms.
  const f = await createFixture(
    jsonReply(200, ALLOW_BODY),
    { evalTimeoutMs: 40, breakerFailureThreshold: 2 },
    { breakerStore: slowStore },
  );

  try {
    const first = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(first.failOpen, false);
    assert.equal(loadCalls, 1);
    assert.equal(f.logs.count('warn', 'breaker store failed'), 1);

    // Wait for the 30ms store.load() promise to settle late; this MUST NOT clear cooldown.
    await lateResolved;
    await new Promise<void>((resolve) => setTimeout(resolve, 10));

    // Subsequent calls during the 5s cooldown must skip the slow store and fall back immediately to #local.
    for (let i = 0; i < 5; i += 1) {
      assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpen, false);
    }
    assert.equal(loadCalls, 1, 'late 30ms resolution must not clear cooldown triggered by 10ms wait timeout');

    // Local breaker still protects during shared store cooldown.
    f.server.respond(jsonReply(503, ''));
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
    assert.equal((await f.client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
    assert.equal(loadCalls, 1);

    // After cooldown + local breaker open window, a now-fast store recovers cleanly.
    storeDelayMs = 0;
    f.server.respond(jsonReply(200, ALLOW_BODY));
    f.clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
    const recovered = await f.client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(recovered.failOpen, false);
    assert.ok(loadCalls >= 2);
    assert.equal(f.logs.count('info', 'breaker store works again'), 1);
  } finally {
    await f.close();
  }
});
