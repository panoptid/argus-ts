import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import test from 'node:test';
import { promisify } from 'node:util';
import {
  ArgusClient,
  OutcomeTypes,
  Reasons,
  type OutcomeType,
} from '../src/index.js';
import {
  ACCEPTED_BODY,
  createFixture,
  jsonReply,
  TEST_API_KEY,
  TEST_DECISION_ID,
} from './helpers.js';

const execFileAsync = promisify(execFile);

test('all six synchronous record* outcome helpers send exact wire payloads', async () => {
  const f = await createFixture(jsonReply(202, ACCEPTED_BODY));
  try {
    const pairs: readonly [OutcomeType, (id: string) => ReturnType<ArgusClient['recordOtpVerify']>][] = [
      [OutcomeTypes.OtpVerify, (id) => f.client.recordOtpVerify(id)],
      [OutcomeTypes.OtpSendFailed, (id) => f.client.recordOtpSendFailed(id)],
      [OutcomeTypes.LoginSucceeded, (id) => f.client.recordLoginSucceeded(id)],
      [OutcomeTypes.LoginFailed, (id) => f.client.recordLoginFailed(id)],
      [OutcomeTypes.FraudConfirmed, (id) => f.client.recordFraudConfirmed(id)],
      [OutcomeTypes.FalsePositive, (id) => f.client.recordFalsePositive(id)],
    ];

    for (const [expectedType, fn] of pairs) {
      const res = await fn(TEST_DECISION_ID);
      assert.deepEqual(res, { accepted: true, deduplicated: false, skipped: false });
      const req = f.server.last();
      assert.equal(req.method, 'POST');
      assert.equal(req.url, '/v1/events');
      assert.equal(req.headers.authorization, `Bearer ${TEST_API_KEY}`);
      assert.equal(
        req.body,
        JSON.stringify({
          decision_id: TEST_DECISION_ID,
          event_type: expectedType,
          occurred_at: '2026-12-20T12:00:00.000Z',
        }),
      );
    }
  } finally {
    await f.close();
  }
});

test('recordOutcome validates UUIDv7 and outcome type before making network requests', async () => {
  const f = await createFixture(jsonReply(202, ACCEPTED_BODY));
  try {
    const blank = await f.client.recordOtpVerify('');
    assert.equal(blank.skipped, true);
    assert.equal(blank.reason, Reasons.MissingDecisionId);
    assert.equal(f.logs.count('warn'), 0);

    for (const badId of [
      '9b2f1c3e-5a7d-4e8f-9a1b-2c3d4e5f6a7b', // UUIDv4
      '019b8a14-c210-7d3e-cb1a-4f9e2c1108ab', // invalid variant
      TEST_DECISION_ID.replace(/-/g, ''),
      `{${TEST_DECISION_ID}}`,
    ]) {
      const r = await f.client.recordOtpVerify(badId);
      assert.equal(r.skipped, true, badId);
      assert.equal(r.reason, Reasons.InvalidDecisionId, badId);
    }

    const badType = await f.client.recordOutcome({
      decisionId: TEST_DECISION_ID,
      type: 'otp.verified' as OutcomeType,
    });
    assert.equal(badType.skipped, true);
    assert.equal(badType.reason, Reasons.InvalidEventType);
    assert.equal(f.server.count, 0);

    // Uppercase UUIDv7 is canonicalized to lowercase.
    const upper = await f.client.recordOtpVerify(` ${TEST_DECISION_ID.toUpperCase()} `);
    assert.equal(upper.accepted, true);
    assert.ok(f.server.last().body.includes(TEST_DECISION_ID));
  } finally {
    await f.close();
  }
});

test('recordOutcomeAsync bounds in-flight queue, captures timestamp immediately, and drains on shutdown', async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });

  const f = await createFixture(
    async (_req, res) => {
      await gate;
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(ACCEPTED_BODY);
    },
    { maxAsyncOutcomes: 2 },
  );

  try {
    const input = { decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify };
    assert.equal(f.client.recordOutcomeAsync(input), true);
    assert.equal(f.client.recordOutcomeAsync(input), true);
    // 3rd exceeds maxAsyncOutcomes=2 -> dropped synchronously.
    assert.equal(f.client.recordOutcomeAsync(input), false);
    assert.equal(f.client.droppedOutcomes, 1);
    assert.equal(f.logs.count('warn', 'outcome report lost'), 1);

    // Advance clock before delivery to confirm occurred_at was captured at call time.
    f.clock.advance(60_000);

    // Shutdown with short timeout returns false while requests are still blocked.
    const timedOut = await f.client.shutdown(25);
    assert.equal(timedOut, false);

    // Rejects new async calls after shutdown started.
    assert.equal(f.client.recordOutcomeAsync(input), false);
    assert.equal(f.client.droppedOutcomes, 2);

    // Blank decisionId is not counted as dropped.
    assert.equal(f.client.recordOutcomeAsync({ decisionId: '', type: OutcomeTypes.OtpVerify }), false);
    assert.equal(f.client.droppedOutcomes, 2);

    // Release server and drain cleanly.
    release();
    const drained = await f.client.shutdown(2_000);
    assert.equal(drained, true);
    assert.equal(f.server.count, 2);
    assert.ok(f.server.last().body.includes('2026-12-20T12:00:00.000Z'));
  } finally {
    await f.close();
  }
});

test('recordOutcomeAsync retries once after 250ms on transport error while breaker is closed', async () => {
  let attempts = 0;
  const f = await createFixture(
    (_req, res) => {
      attempts += 1;
      if (attempts === 1) {
        res.destroy();
        return;
      }
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(ACCEPTED_BODY);
    },
    { eventsTimeoutMs: 2_000, breakerFailureThreshold: 5 },
  );

  try {
    const started = Date.now();
    assert.equal(f.client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }), true);
    const drained = await f.client.shutdown(5_000);
    const elapsed = Date.now() - started;

    assert.equal(drained, true);
    assert.equal(attempts, 2);
    assert.equal(f.client.droppedOutcomes, 0);
    assert.ok(elapsed >= 200, `expected >= 200ms retry delay, got ${elapsed}ms`);
  } finally {
    await f.close();
  }
});

test('recordOutcomeAsync does not retry when breaker opens and serializes rate-limited drop logging before counter update', async () => {
  let counterAtLogTime = -1;
  let logCalls = 0;

  const f = await createFixture(
    jsonReply(503, ''),
    { breakerFailureThreshold: 1 },
  );
  // Create a custom client with an observer logger checking droppedOutcomes inside log().
  let client!: ArgusClient;
  client = new ArgusClient(
    {
      baseUrl: f.server.url,
      apiKey: TEST_API_KEY,
      hmacSecret: 'argus-example-hmac-secret-change-me',
      breakerFailureThreshold: 1,
      eventsTimeoutMs: 500,
    },
    {
      clock: f.clock,
      logger: {
        warn: (msg) => {
          if (msg.includes('outcome report lost')) {
            logCalls += 1;
            counterAtLogTime = client.droppedOutcomes;
          }
        },
      },
    },
  );

  try {
    // Open events breaker synchronously.
    await client.recordOtpVerify(TEST_DECISION_ID);
    assert.equal(f.server.count, 1);

    for (let i = 0; i < 5; i += 1) {
      client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify });
    }
    await client.shutdown(2_000);

    // No extra requests hit server because breaker was open.
    assert.equal(f.server.count, 1);
    assert.equal(client.droppedOutcomes, 5);
    assert.equal(logCalls, 1);
    // Logging occurred BEFORE droppedOutcomes advanced from 0 to 1.
    assert.equal(counterAtLogTime, 0);
  } finally {
    await f.close();
  }
});

test('await client.shutdown() without timeout drains active 250ms retry pause in child process', async () => {
  const indexUrl = new URL('../src/index.js', import.meta.url).href;
  const script = `
    import { ArgusClient, OutcomeTypes } from ${JSON.stringify(indexUrl)};
    let calls = 0;
    let markFirstFailed;
    const firstFailed = new Promise((r) => { markFirstFailed = r; });
    const client = new ArgusClient(
      {
        baseUrl: 'http://127.0.0.1:1',
        apiKey: ${JSON.stringify(TEST_API_KEY)},
        hmacSecret: 'argus-example-hmac-secret-change-me',
        breakerFailureThreshold: 5,
        eventsTimeoutMs: 2000,
      },
      {
        logger: {},
        fetch: async () => {
          calls += 1;
          if (calls === 1) {
            markFirstFailed();
            throw new Error('transient failure');
          }
          return new Response(${JSON.stringify(ACCEPTED_BODY)}, {
            status: 202,
            headers: { 'Content-Type': 'application/json' },
          });
        },
      },
    );
    client.recordOutcomeAsync({ decisionId: ${JSON.stringify(TEST_DECISION_ID)}, type: OutcomeTypes.OtpVerify });
    await firstFailed;
    await new Promise((r) => setTimeout(r, 30));
    const drained = await client.shutdown();
    process.stdout.write(JSON.stringify({ drained, calls, afterShutdown: true }));
  `;

  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    timeout: 20_000,
  });
  assert.notEqual(stdout.trim(), '', 'process exited early while awaiting shutdown() during retry pause');
  assert.deepEqual(JSON.parse(stdout), { drained: true, calls: 2, afterShutdown: true });
});

test('recordOutcomeAsync rejects blank/invalid decisionId synchronously without consuming queue slots', async () => {
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });

  const f = await createFixture(
    async (_req, res) => {
      await gate;
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(ACCEPTED_BODY);
    },
    { maxAsyncOutcomes: 2 },
  );

  try {
    // Burst of blank and invalid UUIDv7 calls must never consume queue slots or drop valid outcomes.
    for (let i = 0; i < 20; i += 1) {
      assert.equal(f.client.recordOutcomeAsync({ decisionId: '', type: OutcomeTypes.OtpVerify }), false);
      assert.equal(f.client.recordOutcomeAsync({ decisionId: '   ', type: OutcomeTypes.OtpVerify }), false);
      assert.equal(
        f.client.recordOutcomeAsync({
          decisionId: '9b2f1c3e-5a7d-4e8f-9a1b-2c3d4e5f6a7b', // UUIDv4, not v7
          type: OutcomeTypes.OtpVerify,
        }),
        false,
      );
    }
    assert.equal(f.client.droppedOutcomes, 0);
    assert.equal(f.server.count, 0);

    // Queue slots are still completely available for valid outcomes.
    assert.equal(f.client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }), true);
    assert.equal(f.client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }), true);
    assert.equal(f.client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }), false);
    assert.equal(f.client.droppedOutcomes, 1);

    release();
    assert.equal(await f.client.shutdown(2_000), true);
    assert.equal(f.server.count, 2);
  } finally {
    await f.close();
  }
});

test('recordOutcomeAsync bounds concurrent in-flight outcome HTTP fetches independently of maxAsyncOutcomes', async () => {
  let active = 0;
  let maxObservedActive = 0;
  const totalToQueue = 40;

  const f = await createFixture(
    async (_req, res) => {
      active += 1;
      maxObservedActive = Math.max(maxObservedActive, active);
      await new Promise<void>((resolve) => setTimeout(resolve, 20));
      active -= 1;
      res.writeHead(202, { 'Content-Type': 'application/json' });
      res.end(ACCEPTED_BODY);
    },
    { maxAsyncOutcomes: 48 },
  );

  try {
    for (let i = 0; i < totalToQueue; i += 1) {
      assert.equal(
        f.client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }),
        true,
      );
    }

    assert.equal(await f.client.shutdown(5_000), true);
    assert.equal(f.server.count, totalToQueue);
    assert.equal(f.client.droppedOutcomes, 0);
    assert.ok(maxObservedActive <= 16, `expected <= 16 concurrent fetches, observed ${maxObservedActive}`);
    assert.equal(maxObservedActive, 16, `expected concurrency pool to saturate at 16, observed ${maxObservedActive}`);
  } finally {
    await f.close();
  }
});

test('timed-out shutdown(timeoutMs) unrefs pending retry timers so child process exits without waiting', async () => {
  const indexUrl = new URL('../src/index.js', import.meta.url).href;
  const script = `
    import { ArgusClient, OutcomeTypes } from ${JSON.stringify(indexUrl)};
    let calls = 0;
    let markFirstFailed;
    const firstFailed = new Promise((r) => { markFirstFailed = r; });
    const client = new ArgusClient(
      {
        baseUrl: 'http://127.0.0.1:1',
        apiKey: ${JSON.stringify(TEST_API_KEY)},
        hmacSecret: 'argus-example-hmac-secret-change-me',
        breakerFailureThreshold: 5,
        eventsTimeoutMs: 2000,
      },
      {
        logger: {},
        fetch: async () => {
          calls += 1;
          if (calls === 1) {
            markFirstFailed();
            throw new Error('transient failure');
          }
          return new Response(${JSON.stringify(ACCEPTED_BODY)}, {
            status: 202,
            headers: { 'Content-Type': 'application/json' },
          });
        },
      },
    );
    client.recordOutcomeAsync({ decisionId: ${JSON.stringify(TEST_DECISION_ID)}, type: OutcomeTypes.OtpVerify });
    await firstFailed;
    await new Promise((r) => setTimeout(r, 20));
    const drained = await client.shutdown(20);
    const afterShutdown = Date.now();
    process.on('exit', () => {
      process.stdout.write(JSON.stringify({ drained, calls, prompt: Date.now() - afterShutdown < 150 }));
    });
  `;

  const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], {
    timeout: 10_000,
  });
  assert.deepEqual(
    JSON.parse(stdout),
    { drained: false, calls: 1, prompt: true },
    'timed-out shutdown(timeoutMs) must unref retry timers and exit before retry fires',
  );
});
