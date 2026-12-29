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
  normalizeConfig,
  Reasons,
  ROUTE_EVALUATE,
  type BreakerState,
  type BreakerStore,
} from '../src/index.js';
import { RouteBreaker, SharedBreakerStore } from '../src/breaker.js';
import { createRedactor, SafeLogger } from '../src/redact.js';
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
    // 1 initial load (t=0) + 1 admit probe load (t=1h) + 1 pre-clear peer check in succeeded().
    assert.equal(fixedLoadCalls, 3);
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

test('in-flight 200 while circuit breaker is open does not clear failures or skip half-open probing', async () => {
  const clock = new FakeClock();
  const baseStore = new MemoryBreakerStore(clock);
  let clearFailuresCalls = 0;
  const countingStore: BreakerStore = {
    load: (key) => baseStore.load(key),
    addFailure: (key, ttlMs) => baseStore.addFailure(key, ttlMs),
    clearFailures: (key) => {
      clearFailuresCalls += 1;
      return baseStore.clearFailures(key);
    },
    open: (key, state, ttlMs) => baseStore.open(key, state, ttlMs),
  };

  let fetchCalls = 0;
  let releaseInFlight!: (response: Response) => void;
  let inFlightStarted!: () => void;
  const inFlightEntered = new Promise<void>((resolve) => {
    inFlightStarted = resolve;
  });
  let nextStatus = 503;

  const logs = new LogCollector();
  const client = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      breakerFailureThreshold: 2,
      breakerOpenDurationMs: DEFAULT_BREAKER_OPEN_DURATION_MS,
      evalTimeoutMs: 5_000,
    },
    {
      clock,
      logger: logs,
      breakerStore: countingStore,
      fetch: async () => {
        fetchCalls += 1;
        if (fetchCalls === 2) {
          inFlightStarted();
          return await new Promise<Response>((resolve) => {
            releaseInFlight = resolve;
          });
        }
        return nextStatus === 200
          ? new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } })
          : new Response('', { status: nextStatus });
      },
    },
  );

  // Call 1 fails (failures = 1, dirty = true).
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');

  // Call 2 is admitted while closed and held in flight.
  const inFlightPromise = client.evaluateOtpSend({ ip: TEST_IP });
  await inFlightEntered;

  // Call 3 fails (failures = 2), tripping the breaker open for 15s.
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCalls, 3);

  // In-flight Call 2 completes with 200 while the breaker is open: must NOT clear failures.
  releaseInFlight(new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } }));
  const inFlightDecision = await inFlightPromise;
  assert.equal(inFlightDecision.failOpen, false);
  assert.equal(clearFailuresCalls, 0, 'in-flight success while open must not clear shared failures');
  assert.equal(logs.count('info', 'circuit breaker closed'), 0);

  // Still open right before openDurationMs elapses.
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS - 1);
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCalls, 3);

  // Once openDurationMs expires, breaker is HALF-OPEN: a single failed probe re-opens immediately.
  clock.advance(1);
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
  assert.equal(fetchCalls, 4);
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCalls, 4, 'breaker must remain half-open and re-open after 1 failed probe');

  // After the second open window, a healthy half-open probe closes the breaker cleanly.
  nextStatus = 200;
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
  const recovered = await client.evaluateOtpSend({ ip: TEST_IP });
  assert.equal(recovered.failOpen, false);
  assert.equal(clearFailuresCalls, 1);
  assert.equal(logs.count('info', 'circuit breaker closed'), 1);
});

test('half-open probe succeeding after concurrent 429 re-opens breaker keeps breaker open until Retry-After and sends 1 probe afterward', async () => {
  const clock = new FakeClock();
  const baseStore = new MemoryBreakerStore(clock);
  let clearFailuresCalls = 0;
  const countingStore: BreakerStore = {
    load: (key) => baseStore.load(key),
    addFailure: (key, ttlMs) => baseStore.addFailure(key, ttlMs),
    clearFailures: (key) => {
      clearFailuresCalls += 1;
      return baseStore.clearFailures(key);
    },
    open: (key, state, ttlMs) => baseStore.open(key, state, ttlMs),
  };

  let fetchCalls = 0;
  let releaseSlowRegular!: (response: Response) => void;
  let slowRegularStarted!: () => void;
  const slowRegularEntered = new Promise<void>((resolve) => {
    slowRegularStarted = resolve;
  });

  let releaseProbe1!: (response: Response) => void;
  let probe1Started!: () => void;
  const probe1Entered = new Promise<void>((resolve) => {
    probe1Started = resolve;
  });

  let releaseProbe2!: (response: Response) => void;
  let probe2Started!: () => void;
  const probe2Entered = new Promise<void>((resolve) => {
    probe2Started = resolve;
  });

  let defaultStatus = 503;

  const logs = new LogCollector();
  const client = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      breakerFailureThreshold: 3,
      breakerOpenDurationMs: DEFAULT_BREAKER_OPEN_DURATION_MS,
      evalTimeoutMs: 5_000,
    },
    {
      clock,
      logger: logs,
      breakerStore: countingStore,
      fetch: async () => {
        fetchCalls += 1;
        if (fetchCalls === 1) {
          slowRegularStarted();
          return await new Promise<Response>((resolve) => {
            releaseSlowRegular = resolve;
          });
        }
        if (fetchCalls === 5) {
          probe1Started();
          return await new Promise<Response>((resolve) => {
            releaseProbe1 = resolve;
          });
        }
        if (fetchCalls === 6) {
          probe2Started();
          return await new Promise<Response>((resolve) => {
            releaseProbe2 = resolve;
          });
        }
        return defaultStatus === 200
          ? new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } })
          : new Response('', { status: defaultStatus });
      },
    },
  );

  // 1. Slow regular request starts while breaker is closed and stays in flight.
  const slowRegularPromise = client.evaluateOtpSend({ ip: TEST_IP });
  await slowRegularEntered;

  // 2. Three consecutive 503 failures trip the breaker open for 15s.
  for (let i = 0; i < 3; i += 1) {
    assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
  }
  assert.equal(fetchCalls, 4);
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);

  // 3. Open window expires -> single half-open probe starts and stays in flight.
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
  const probe1Promise = client.evaluateOtpSend({ ip: TEST_IP });
  await probe1Entered;
  assert.equal(fetchCalls, 5);
  assert.equal(
    (await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason,
    Reasons.BreakerOpen,
    'only one half-open probe may be in flight at a time',
  );

  // 4. Concurrent in-flight request returns HTTP 429 with Retry-After: 20, re-opening the breaker.
  releaseSlowRegular(new Response('', { status: 429, headers: { 'Retry-After': '20' } }));
  assert.equal((await slowRegularPromise).failOpenReason, Reasons.RateLimited);

  // 5. Half-open probe now returns 200 while the 429 open window is active: must NOT clear failures or close breaker.
  releaseProbe1(new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } }));
  assert.equal((await probe1Promise).failOpen, false);
  assert.equal(clearFailuresCalls, 0, 'probe success during active 429 open window must not clear failures');
  assert.equal(logs.count('info', 'circuit breaker closed'), 0);

  // 6. Breaker stays open for the entire 20s Retry-After window.
  clock.advance(19_999);
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCalls, 5);

  // 7. Once Retry-After elapses, breaker enters half-open and sends EXACTLY 1 probe.
  clock.advance(1);
  const probe2Promise = client.evaluateOtpSend({ ip: TEST_IP });
  await probe2Entered;
  assert.equal(fetchCalls, 6);

  // Concurrent caller during the post-Retry-After probe MUST fail open as breaker_open (not fully closed).
  assert.equal(
    (await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason,
    Reasons.BreakerOpen,
    'breaker must admit only 1 half-open probe after Retry-After',
  );
  assert.equal(fetchCalls, 6);

  // Failing that single probe immediately re-opens the breaker instead of allowing threshold - 1 extra calls.
  releaseProbe2(new Response('', { status: 503 }));
  assert.equal((await probe2Promise).failOpenReason, 'http_503');
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCalls, 6);

  // Advancing past the re-opened window lets a healthy probe close the breaker cleanly.
  defaultStatus = 200;
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
  const recovered = await client.evaluateOtpSend({ ip: TEST_IP });
  assert.equal(recovered.failOpen, false);
  assert.equal(fetchCalls, 7);
  assert.equal(clearFailuresCalls, 1);
  assert.equal(logs.count('info', 'circuit breaker closed'), 1);
});

test('half-open probe succeeding after a peer process re-opens the shared breaker does not clear shared failures', async () => {
  const clock = new FakeClock();
  const baseStore = new MemoryBreakerStore(clock);
  let clearFailuresCalls = 0;
  const sharedStore: BreakerStore = {
    load: (key) => baseStore.load(key),
    addFailure: (key, ttlMs) => baseStore.addFailure(key, ttlMs),
    clearFailures: (key) => {
      clearFailuresCalls += 1;
      return baseStore.clearFailures(key);
    },
    open: (key, state, ttlMs) => baseStore.open(key, state, ttlMs),
  };

  let fetchCallsA = 0;
  let releaseProbeA1!: (response: Response) => void;
  let probeA1Started!: () => void;
  const probeA1Entered = new Promise<void>((resolve) => {
    probeA1Started = resolve;
  });

  let releaseProbeA2!: (response: Response) => void;
  let probeA2Started!: () => void;
  const probeA2Entered = new Promise<void>((resolve) => {
    probeA2Started = resolve;
  });

  let statusA = 503;
  const logsA = new LogCollector();
  const processA = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      breakerFailureThreshold: 3,
      breakerOpenDurationMs: DEFAULT_BREAKER_OPEN_DURATION_MS,
      evalTimeoutMs: 5_000,
    },
    {
      clock,
      logger: logsA,
      breakerStore: sharedStore,
      fetch: async () => {
        fetchCallsA += 1;
        if (fetchCallsA === 4) {
          probeA1Started();
          return await new Promise<Response>((resolve) => {
            releaseProbeA1 = resolve;
          });
        }
        if (fetchCallsA === 5) {
          probeA2Started();
          return await new Promise<Response>((resolve) => {
            releaseProbeA2 = resolve;
          });
        }
        return statusA === 200
          ? new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } })
          : new Response('', { status: statusA });
      },
    },
  );

  let fetchCallsB = 0;
  const processB = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      breakerFailureThreshold: 3,
      breakerOpenDurationMs: DEFAULT_BREAKER_OPEN_DURATION_MS,
      evalTimeoutMs: 5_000,
    },
    {
      clock,
      logger: new LogCollector(),
      breakerStore: sharedStore,
      fetch: async () => {
        fetchCallsB += 1;
        return new Response('', { status: 429, headers: { 'Retry-After': '30' } });
      },
    },
  );

  // 1. Process A opens the shared breaker with 3 consecutive 503s.
  for (let i = 0; i < 3; i += 1) {
    assert.equal((await processA.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
  }
  assert.equal(fetchCallsA, 3);
  assert.equal((await processA.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);

  // 2. Open window expires -> Process A starts a half-open probe and holds it in flight.
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
  const probeA1Promise = processA.evaluateOtpSend({ ip: TEST_IP });
  await probeA1Entered;
  assert.equal(fetchCallsA, 4);

  // 3. Process B receives 429 Retry-After: 30 and re-opens the shared breaker while Process A's probe is in flight.
  assert.equal((await processB.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.RateLimited);
  assert.equal(fetchCallsB, 1);

  // 4. Process A's stale probe now returns 200: must detect the peer-opened shared breaker, mirror it locally,
  //    skip clearFailures, and NOT log recovery.
  releaseProbeA1(new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } }));
  assert.equal((await probeA1Promise).failOpen, false);
  assert.equal(clearFailuresCalls, 0, 'stale probe must not clear peer-opened shared breaker failures');
  assert.equal(logsA.count('info', 'circuit breaker closed'), 0);

  // 5. Process A stays open for the entire 30s Retry-After window.
  clock.advance(29_999);
  assert.equal((await processA.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCallsA, 4);

  // 6. After 30s Retry-After elapses, Process A enters half-open and sends ONLY 1 probe (not threshold=3 calls).
  clock.advance(1);
  const probeA2Promise = processA.evaluateOtpSend({ ip: TEST_IP });
  await probeA2Entered;
  assert.equal(fetchCallsA, 5);
  assert.equal(
    (await processA.evaluateOtpSend({ ip: TEST_IP })).failOpenReason,
    Reasons.BreakerOpen,
    'Process A must send only 1 half-open probe after peer Retry-After expires',
  );
  assert.equal(fetchCallsA, 5);

  // 7. Failing that single probe immediately re-opens the breaker.
  releaseProbeA2(new Response('', { status: 503 }));
  assert.equal((await probeA2Promise).failOpenReason, 'http_503');
  assert.equal((await processA.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCallsA, 5);

  // 8. After the new open window expires, a healthy probe closes the shared breaker cleanly.
  statusA = 200;
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
  const recovered = await processA.evaluateOtpSend({ ip: TEST_IP });
  assert.equal(recovered.failOpen, false);
  assert.equal(fetchCallsA, 6);
  assert.equal(clearFailuresCalls, 1);
  assert.equal(logsA.count('info', 'circuit breaker closed'), 1);
});

test('post-await openUntilMs re-check in RouteBreaker.succeeded() suppresses clear when local 429 lands mid-load', async () => {
  const clock = new FakeClock();
  const baseStore = new MemoryBreakerStore(clock);
  let clearFailuresCalls = 0;

  let blockNextLoad = false;
  let loadBlockedResolve!: () => void;
  const loadBlockedEntered = new Promise<void>((resolve) => {
    loadBlockedResolve = resolve;
  });
  let releaseBlockedLoad!: () => void;
  const blockedLoadGate = new Promise<void>((resolve) => {
    releaseBlockedLoad = resolve;
  });

  const controlledStore: BreakerStore = {
    load: async (key) => {
      // Capture pre-429 snapshot so #openedByPeer() sees an expired openUntilMs when resumed.
      const snapshot = await baseStore.load(key);
      if (blockNextLoad) {
        blockNextLoad = false;
        loadBlockedResolve();
        await blockedLoadGate;
      }
      return snapshot;
    },
    addFailure: (key, ttlMs) => baseStore.addFailure(key, ttlMs),
    clearFailures: (key) => {
      clearFailuresCalls += 1;
      return baseStore.clearFailures(key);
    },
    open: (key, state, ttlMs) => baseStore.open(key, state, ttlMs),
  };

  let fetchCalls = 0;
  let releaseSlowRegular!: (response: Response) => void;
  let slowRegularStarted!: () => void;
  const slowRegularEntered = new Promise<void>((resolve) => {
    slowRegularStarted = resolve;
  });

  let releaseProbe1!: (response: Response) => void;
  let probe1Started!: () => void;
  const probe1Entered = new Promise<void>((resolve) => {
    probe1Started = resolve;
  });

  let releaseProbe2!: (response: Response) => void;
  let probe2Started!: () => void;
  const probe2Entered = new Promise<void>((resolve) => {
    probe2Started = resolve;
  });

  let defaultStatus = 503;
  const logs = new LogCollector();
  const client = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      breakerFailureThreshold: 3,
      breakerOpenDurationMs: DEFAULT_BREAKER_OPEN_DURATION_MS,
      evalTimeoutMs: 5_000,
    },
    {
      clock,
      logger: logs,
      breakerStore: controlledStore,
      fetch: async () => {
        fetchCalls += 1;
        if (fetchCalls === 1) {
          slowRegularStarted();
          return await new Promise<Response>((resolve) => {
            releaseSlowRegular = resolve;
          });
        }
        if (fetchCalls === 5) {
          probe1Started();
          return await new Promise<Response>((resolve) => {
            releaseProbe1 = resolve;
          });
        }
        if (fetchCalls === 6) {
          probe2Started();
          return await new Promise<Response>((resolve) => {
            releaseProbe2 = resolve;
          });
        }
        return defaultStatus === 200
          ? new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } })
          : new Response('', { status: defaultStatus });
      },
    },
  );

  // 1. Hold a slow regular request in flight while closed, then trip the breaker open with 3x 503.
  const slowRegularPromise = client.evaluateOtpSend({ ip: TEST_IP });
  await slowRegularEntered;
  for (let i = 0; i < 3; i += 1) {
    assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
  }
  assert.equal(fetchCalls, 4);
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);

  // 2. Open window expires -> half-open probe starts and stays in flight.
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
  const probe1Promise = client.evaluateOtpSend({ ip: TEST_IP });
  await probe1Entered;
  assert.equal(fetchCalls, 5);

  // 3. Probe 1 returns 200 and yields inside #openedByPeer()'s store.load() BEFORE any 429 occurs.
  blockNextLoad = true;
  releaseProbe1(new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } }));
  await loadBlockedEntered;

  // 4. While probe 1 is suspended at `await this.#openedByPeer(...)`, slow regular receives 429 Retry-After: 20,
  //    opening the local breaker for 20s.
  releaseSlowRegular(new Response('', { status: 429, headers: { 'Retry-After': '20' } }));
  assert.equal((await slowRegularPromise).failOpenReason, Reasons.RateLimited);

  // 5. Resume probe 1's stale pre-429 store.load() snapshot: #openedByPeer() returns false, so ONLY the
  //    post-await local openUntilMs re-check prevents clearing failures and logging recovery.
  releaseBlockedLoad();
  assert.equal((await probe1Promise).failOpen, false);
  assert.equal(clearFailuresCalls, 0, 'post-await re-check must suppress clearFailures after concurrent local 429');
  assert.equal(logs.count('info', 'circuit breaker closed'), 0);

  // 6. Breaker stays open for the entire 20s Retry-After window, then enters half-open (1 probe only).
  clock.advance(19_999);
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  assert.equal(fetchCalls, 5);

  clock.advance(1);
  const probe2Promise = client.evaluateOtpSend({ ip: TEST_IP });
  await probe2Entered;
  assert.equal(fetchCalls, 6);
  assert.equal(
    (await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason,
    Reasons.BreakerOpen,
    'breaker must remain half-open (single probe) rather than fully closed',
  );
  assert.equal(fetchCalls, 6);

  // Failing that single probe re-opens immediately; a healthy probe afterward closes cleanly.
  releaseProbe2(new Response('', { status: 503 }));
  assert.equal((await probe2Promise).failOpenReason, 'http_503');
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);

  defaultStatus = 200;
  clock.advance(DEFAULT_BREAKER_OPEN_DURATION_MS);
  const recovered = await client.evaluateOtpSend({ ip: TEST_IP });
  assert.equal(recovered.failOpen, false);
  assert.equal(clearFailuresCalls, 1);
  assert.equal(logs.count('info', 'circuit breaker closed'), 1);
});

test('post-response breaker store waits stay bounded by remaining evalTimeoutMs budget', async () => {
  const clock = new FakeClock();
  const baseStore = new MemoryBreakerStore(clock);
  const delay = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

  let postResponseDelayMs = 0;
  let delayNextLoad = false;
  let clearFailuresCompleted = 0;
  let addFailureCompleted = 0;
  const slowHealthyStore: BreakerStore = {
    load: async (key) => {
      if (delayNextLoad && postResponseDelayMs > 0) {
        await delay(postResponseDelayMs);
      }
      return baseStore.load(key);
    },
    addFailure: async (key, ttlMs) => {
      if (postResponseDelayMs > 0) {
        await delay(postResponseDelayMs);
      }
      const n = await baseStore.addFailure(key, ttlMs);
      addFailureCompleted += 1;
      return n;
    },
    clearFailures: async (key) => {
      if (postResponseDelayMs > 0) {
        await delay(postResponseDelayMs);
      }
      await baseStore.clearFailures(key);
      clearFailuresCompleted += 1;
    },
    open: async (key, state, ttlMs) => {
      if (postResponseDelayMs > 0) {
        await delay(postResponseDelayMs);
      }
      return baseStore.open(key, state, ttlMs);
    },
  };

  let mode: 'fail503' | 'slow200' | 'hang' = 'fail503';
  const logs = new LogCollector();
  const evalTimeoutMs = 240;
  const client = new ArgusClient(
    {
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      breakerFailureThreshold: 5,
      evalTimeoutMs,
    },
    {
      clock,
      logger: logs,
      breakerStore: slowHealthyStore,
      fetch: async (_url, init) => {
        if (mode === 'fail503') {
          return new Response('', { status: 503 });
        }
        if (mode === 'slow200') {
          // Arm post-response store latency after admit() so HTTP gets ~185ms (55ms headroom)
          // and succeeded() faces 2 x 40ms = 80ms of store waits with only ~55ms budget left.
          delayNextLoad = true;
          await delay(185);
          return new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } });
        }
        return await new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason ?? new Error('aborted')), {
            once: true,
          });
        });
      },
    },
  );

  // 1. Seed a prior failure so the next 200 triggers both #openedByPeer() and clearFailures().
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, 'http_503');
  assert.equal(addFailureCompleted, 1);

  // 2. Recovery call: HTTP 200 finishes with ~55ms budget left while post-response store ops take 40ms + 40ms.
  //    Caller must return at the evalTimeoutMs deadline (~240ms) BEFORE clearFailures finishes in the background.
  postResponseDelayMs = 40;
  mode = 'slow200';
  const startedRecovery = performance.now();
  const recovered = await client.evaluateOtpSend({ ip: TEST_IP });
  const recoveryElapsedMs = performance.now() - startedRecovery;
  const clearedAtReturn = clearFailuresCompleted;

  assert.equal(recovered.failOpen, false);
  assert.equal(clearedAtReturn, 0, 'recovery call must return at evalTimeoutMs before slow clearFailures finishes');
  assert.ok(
    recoveryElapsedMs < evalTimeoutMs + 40,
    `recovery call took ${recoveryElapsedMs.toFixed(1)}ms, exceeding evalTimeoutMs=${evalTimeoutMs}ms budget`,
  );

  // Background clearFailures still completes without falsely putting the healthy 40ms store into cooldown.
  await delay(90);
  assert.equal(clearFailuresCompleted, 1, 'clearFailures must complete in background after returning at budget');
  assert.equal(logs.count('warn', 'breaker store failed'), 0, 'healthy 40ms store must not enter cooldown');

  // 3. Timed-out HTTP call: remaining budget is 0ms when permit.failed() runs, so caller returns right at
  //    evalTimeoutMs (~240ms) BEFORE shared addFailure finishes, while addFailure completes in the background.
  delayNextLoad = false;
  mode = 'hang';
  const beforeTimeoutFailures = addFailureCompleted;
  const startedTimeout = performance.now();
  const timedOut = await client.evaluateOtpSend({ ip: TEST_IP });
  const timeoutElapsedMs = performance.now() - startedTimeout;
  const failuresAtReturn = addFailureCompleted;

  assert.equal(timedOut.failOpenReason, Reasons.TransportError);
  assert.equal(
    failuresAtReturn,
    beforeTimeoutFailures,
    'timed-out call must not block past evalTimeoutMs waiting for post-response addFailure',
  );
  assert.ok(
    timeoutElapsedMs < evalTimeoutMs + 40,
    `timed-out call took ${timeoutElapsedMs.toFixed(1)}ms, exceeding evalTimeoutMs=${evalTimeoutMs}ms budget`,
  );

  await delay(90);
  assert.equal(
    addFailureCompleted,
    beforeTimeoutFailures + 1,
    'addFailure must still complete in background after an HTTP timeout',
  );
  assert.equal(logs.count('warn', 'breaker store failed'), 0, 'healthy store must not enter cooldown on call timeout');
});

test('a success that runs out of budget during the peer check never clears a breaker opened by a peer', async () => {
  const clock = new FakeClock();
  const shared = new MemoryBreakerStore(clock);
  const key = breakerKey('https://api.panoptid.online', TEST_API_KEY, 'evaluate');
  const delay = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
  await shared.addFailure(key, 60_000); // the success below has a failure streak to clear

  let slow = false;
  let loadsAfterResponse = 0;
  let clearFailuresCalls = 0;
  const store: BreakerStore = {
    load: async (k) => {
      if (slow) {
        await delay(20);
        loadsAfterResponse += 1;
      }
      return shared.load(k);
    },
    addFailure: (k, ttlMs) => shared.addFailure(k, ttlMs),
    clearFailures: (k) => {
      clearFailuresCalls += 1;
      return shared.clearFailures(k);
    },
    open: (k, state, ttlMs) => shared.open(k, state, ttlMs),
  };

  // 1. Caller AbortSignal cuts off wait during the 20 ms peer check.
  const caller = new AbortController();
  const client = new ArgusClient(
    { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET, evalTimeoutMs: 2_000 },
    {
      clock,
      logger: new LogCollector(),
      breakerStore: store,
      fetch: async () => {
        // While this call is in flight, a peer process opens the shared breaker.
        await shared.open(key, { failures: 5, openUntilMs: clock.now() + 20_000 }, 80_000);
        slow = true;
        setTimeout(() => caller.abort(), 5); // the caller stops waiting during the 20 ms peer check
        return new Response(ALLOW_BODY, { status: 200, headers: { 'Content-Type': 'application/json' } });
      },
    },
  );

  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP }, { signal: caller.signal })).failOpen, false);
  assert.equal(loadsAfterResponse, 0, 'the caller must not wait for the slow peer check');
  await delay(60);
  assert.equal(loadsAfterResponse, 1, 'the peer check must finish in the background');
  assert.equal(clearFailuresCalls, 0);
  assert.equal((await shared.load(key)).failures, 5, 'the streak of the peer must survive');

  // 2. evalTimeoutMs budget timer expires during the 25 ms peer check (and when already 0 ms).
  for (const preSleepMs of [0, 20]) {
    const clock2 = new FakeClock();
    const shared2 = new MemoryBreakerStore(clock2);
    await shared2.addFailure(key, 60_000);
    let slow2 = false;
    let loadsAfterResponse2 = 0;
    let clearFailuresCalls2 = 0;
    const store2: BreakerStore = {
      load: async (k) => {
        if (slow2) {
          await delay(30);
          loadsAfterResponse2 += 1;
        }
        return shared2.load(k);
      },
      addFailure: (k, ttlMs) => shared2.addFailure(k, ttlMs),
      clearFailures: (k) => {
        clearFailuresCalls2 += 1;
        return shared2.clearFailures(k);
      },
      open: (k, state, ttlMs) => shared2.open(k, state, ttlMs),
    };
    const cfg2 = normalizeConfig({
      baseUrl: 'https://api.panoptid.online',
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
    });
    const safeLogger2 = new SafeLogger(new LogCollector(), createRedactor([TEST_API_KEY, TEST_HMAC_SECRET]));
    const breaker2 = new RouteBreaker(
      ROUTE_EVALUATE,
      cfg2,
      new MemoryBreakerStore(clock2),
      new SharedBreakerStore(store2, clock2, safeLogger2),
      clock2,
      safeLogger2,
    );

    const permit = await breaker2.admit(50, undefined, performance.now() + 8);
    assert.ok(permit, 'expected closed permit');
    if (preSleepMs > 0) {
      await delay(preSleepMs); // exhaust remaining budget to 0 ms before succeeded()
    }
    await shared2.open(key, { failures: 5, openUntilMs: clock2.now() + 20_000 }, 80_000);
    slow2 = true;

    await permit.succeeded();
    permit.release();
    assert.equal(loadsAfterResponse2, 0, `caller must not wait past budget (preSleepMs=${preSleepMs})`);
    await delay(65);
    assert.equal(loadsAfterResponse2, 1, `peer check must finish in background (preSleepMs=${preSleepMs})`);
    assert.equal(clearFailuresCalls2, 0);
    assert.equal((await shared2.load(key)).failures, 5, 'peer streak must survive budget exhaustion');
  }
});
