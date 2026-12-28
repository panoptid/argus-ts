import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import test from 'node:test';
import { inspect, promisify } from 'node:util';
import { createArgusMiddleware, recordOutcomeOnFinish } from '../src/adapters/express.js';
import { createArgusPreHandler } from '../src/adapters/fastify.js';
import { runDoctorCli } from '../src/cli/doctor.js';
import { ArgusClient, ArgusError, OutcomeTypes, REDACTED, Reasons, type BreakerStore } from '../src/index.js';
import {
  ACCEPTED_BODY,
  ALLOW_BODY,
  FakeClock,
  LogCollector,
  TEST_API_KEY,
  TEST_DECISION_ID,
  TEST_HMAC_SECRET,
  TEST_IP,
  TEST_PHONE,
} from './helpers.js';

const execFileAsync = promisify(execFile);
const CONFIG = { baseUrl: 'https://api.panoptid.online', apiKey: TEST_API_KEY, hmacSecret: TEST_HMAC_SECRET };

// JavaScript does not guarantee that Error.message is a string: Object.assign(new Error(), jsonErrorBody).
const nonStringMessage = (): Error => Object.assign(new Error(), { message: ['phone must be a string'] });
const throwingGetter = (): Error =>
  Object.defineProperty(new Error('x'), 'message', {
    get() {
      throw new Error('getter');
    },
  });

for (const [label, make] of [
  ['non-string message', nonStringMessage],
  ['throwing message getter', throwingGetter],
] as const) {
  test(`adapters stay fail-open when user code throws an Error with a ${label}`, async () => {
    const unhandled: unknown[] = [];
    const onUnhandled = (e: unknown): void => void unhandled.push(e);
    process.on('unhandledRejection', onUnhandled);
    try {
      const client = new ArgusClient(CONFIG, { logger: {}, fetch: async () => new Response(ALLOW_BODY) });
      const extractInput = (): never => {
        throw make();
      };
      let nextCalls = 0;
      const res = {
        locals: {},
        status() {
          return this;
        },
        json() {
          return this;
        },
      };
      createArgusMiddleware(client, { extractInput })({ ip: TEST_IP, headers: {} }, res, () => {
        nextCalls += 1;
      });
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(nextCalls, 1, 'Express request must continue');
      await createArgusPreHandler(client, { extractInput })(
        { ip: TEST_IP, headers: {} },
        {
          code() {
            return this;
          },
          send() {
            return this;
          },
        },
      );
      assert.doesNotThrow(() => recordOutcomeOnFinish(client, res, extractInput));
      assert.deepEqual(unhandled, []);
    } finally {
      process.off('unhandledRejection', onUnhandled);
    }
  });
}

test('an abort reason with a non-string message or throwing getter cancels immediately and never raises uncaughtException', async () => {
  const indexUrl = new URL('../src/index.js', import.meta.url).href;
  for (const makeReasonExpr of [
    `Object.assign(new Error(), { message: { code: 499 } })`,
    `Object.defineProperty(new Error('x'), 'message', { get() { throw new Error('getter'); } })`,
  ]) {
    const script = `
      import { ArgusClient } from ${JSON.stringify(indexUrl)};
      const c = new ArgusClient(${JSON.stringify({ ...CONFIG, evalTimeoutMs: 2000 })}, { logger: {}, fetch: () => new Promise(() => {}) });
      const ac = new AbortController();
      setTimeout(() => ac.abort(${makeReasonExpr}), 20);
      const t = Date.now();
      const d = await c.evaluateOtpSend({ ip: '203.0.113.42' }, { signal: ac.signal });
      console.log(JSON.stringify({ reason: d.failOpenReason, fast: Date.now() - t < 1000 }));`;
    const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], { timeout: 10_000 });
    assert.deepEqual(JSON.parse(stdout), { reason: Reasons.Canceled, fast: true });
  }
});

test('fetch throwing non-string message or throwing getter counts as transport_error and rejects netIntel with ArgusError', async () => {
  for (const make of [nonStringMessage, throwingGetter]) {
    const client = new ArgusClient(
      { ...CONFIG, breakerFailureThreshold: 1 },
      {
        logger: {},
        fetch: async () => {
          throw make();
        },
      },
    );
    const d1 = await client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(d1.failOpenReason, Reasons.TransportError);
    // Counted as a breaker failure (threshold 1), so next call short-circuits as breaker_open.
    const d2 = await client.evaluateOtpSend({ ip: TEST_IP });
    assert.equal(d2.failOpenReason, Reasons.BreakerOpen);

    await assert.rejects(
      () => client.netIntel(TEST_IP),
      (err: unknown) => err instanceof ArgusError && err.reason === Reasons.TransportError,
    );
  }
});

test('timed-out shutdown() leaves neither retry timers nor queued outcomes keeping the process alive', async () => {
  const run = async (mode: 'retry' | 'queue'): Promise<Record<string, number | boolean>> => {
    const script = `
      import { ArgusClient } from ${JSON.stringify(new URL('../src/index.js', import.meta.url).href)};
      let calls = 0;
      const c = new ArgusClient(${JSON.stringify(CONFIG)}, { logger: {}, fetch: async () => {
        calls += 1;
        if (${JSON.stringify(mode)} === 'retry') throw new Error('transient');
        await new Promise((r) => setTimeout(r, 200));
        return new Response('{"accepted":true}', { status: 202 });
      } });
      for (let i = 0; i < ${mode === 'retry' ? 1 : 80}; i += 1) c.recordOutcomeAsync({ decisionId: ${JSON.stringify(TEST_DECISION_ID)}, type: 'otp.verify' });
      await new Promise((r) => setTimeout(r, 20));
      const drained = await c.shutdown(20);
      const t = Date.now();
      // Recorded at process exit: anything still ref'd after shutdown() shows up here.
      process.on('exit', () => console.log(JSON.stringify({ drained, calls, dropped: c.droppedOutcomes, prompt: Date.now() - t < 600 })));`;
    const { stdout } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], { timeout: 10_000 });
    return JSON.parse(stdout) as Record<string, number | boolean>;
  };
  const [retry, queue] = await Promise.all([run('retry'), run('queue')]);
  assert.deepEqual(retry, { drained: false, calls: 1, dropped: 0, prompt: true });
  assert.deepEqual(queue, { drained: false, calls: 16, dropped: 64, prompt: true });
});

test('a corrupt far-future open timestamp opens the breaker for 1 hour once, not again as it comes within reach', async () => {
  const clock = new FakeClock();
  const openUntilMs = clock.now() + 24 * 3_600_000;
  const breakerStore: BreakerStore = {
    load: async () => ({ failures: 0, openUntilMs }),
    addFailure: async () => 1,
    clearFailures: async () => {},
    open: async () => {},
  };
  const client = new ArgusClient(CONFIG, { logger: {}, clock, breakerStore, fetch: async () => new Response(ALLOW_BODY) });
  assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.BreakerOpen);
  for (let hour = 1; hour <= 24; hour += 0.5) {
    clock.advance(hour === 1 ? 3_600_000 : 1_800_000);
    assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpen, false, `reopened at T0+${hour}h`);
  }
});

test('oversized bodies fail fast even when cancel() never settles (response.clone() in a fetch wrapper)', async () => {
  let clone: Response | undefined;
  for (const headers of [{ 'Content-Length': String(5 * 1024 * 1024) }, {}] as Record<string, string>[]) {
    const client = new ArgusClient(
      { ...CONFIG, evalTimeoutMs: 3_000 },
      {
        logger: {},
        fetch: async () => {
          const body = new ReadableStream<Uint8Array>({ pull: (c) => c.enqueue(new Uint8Array(300 * 1024)) });
          const response = new Response(body, { headers });
          clone = response.clone();
          return response;
        },
      },
    );
    const started = Date.now();
    assert.equal((await client.evaluateOtpSend({ ip: TEST_IP })).failOpenReason, Reasons.InvalidResponse);
    assert.ok(Date.now() - started < 1_500);
  }
  assert.ok(clone);
});

test('multi-line secrets do not survive in cause.stack, and argus-doctor masks arg_* in an accepted base URL', async () => {
  const hmacSecret = 'first-line-aaaaaaaaaaaaaaaaaaaa\nsecond-line-bbbbbbbbbbbbbbbbbbb';
  const client = new ArgusClient(
    { ...CONFIG, hmacSecret },
    {
      logger: {},
      fetch: async () => {
        throw new Error(`sign failed: ${hmacSecret}`);
      },
    },
  );
  const { error } = await client.evaluateOtpSend({ ip: TEST_IP });
  const dump = inspect(error, { customInspect: false, showHidden: true, depth: 9 });
  assert.equal(/first-line-a|second-line-b/.test(dump), false);
  assert.match(dump, /\n\s+at /, 'frames are preserved');

  let out = '';
  await runDoctorCli(['--no-network', '--json', '--base-url', 'https://example.com/arg_live_0123456789'], {
    env: {},
    stdout: (s) => {
      out += s;
    },
  });
  assert.equal(out.includes('arg_live_0123456789'), false);
  void OutcomeTypes;
});

test('default client logger prints redacted stderr errors when adapter extractInput or next() throws', async () => {
  const indexUrl = new URL('../src/index.js', import.meta.url).href;
  const expressUrl = new URL('../src/adapters/express.js', import.meta.url).href;
  const fastifyUrl = new URL('../src/adapters/fastify.js', import.meta.url).href;
  const script = `
    import { ArgusClient } from ${JSON.stringify(indexUrl)};
    import { createArgusMiddleware } from ${JSON.stringify(expressUrl)};
    import { createArgusPreHandler } from ${JSON.stringify(fastifyUrl)};
    const c = new ArgusClient(${JSON.stringify(CONFIG)}, { fetch: async () => new Response(${JSON.stringify(ALLOW_BODY)}) });
    const res = { locals: {}, status() { return this; }, json() { return this; } };
    createArgusMiddleware(c, {
      extractInput: () => { throw new Error('express bad ' + ${JSON.stringify(TEST_API_KEY)}); },
    })({ ip: '203.0.113.42', headers: {} }, res, () => {});
    createArgusMiddleware(c, {
      extractInput: () => ({ ip: '203.0.113.42' }),
    })({ ip: '203.0.113.42', headers: {} }, res, () => {
      throw new Error('next failed ' + ${JSON.stringify(TEST_PHONE)});
    });
    await createArgusPreHandler(c, {
      extractInput: () => { throw new Error('fastify bad ' + ${JSON.stringify(TEST_HMAC_SECRET)}); },
    })({ ip: '203.0.113.42', headers: {} }, { code() { return this; }, send() { return this; } });
    await new Promise((r) => setTimeout(r, 40));
  `;
  const { stderr } = await execFileAsync(process.execPath, ['--input-type=module', '-e', script], { timeout: 10_000 });
  assert.match(stderr, /extractInput threw an error, failing open/);
  assert.match(stderr, /Express next\(\) threw synchronously/);
  assert.equal(stderr.includes(TEST_API_KEY), false);
  assert.equal(stderr.includes(TEST_HMAC_SECRET), false);
  assert.equal(stderr.includes(TEST_PHONE), false);
  assert.ok(stderr.includes(REDACTED));
});

test('ArgusError constructor redacts problem directly, preserves safe uppercase cause code, and preserves CallerAbortError isTimeout', async () => {
  // 1. Direct ArgusError constructor redacts problem fields even when not pre-redacted by client.
  const direct = new ArgusError({
    op: 'evaluate',
    reason: 'http_422',
    code: 'HTTP_ERROR',
    statusCode: 422,
    problem: {
      type: 'https://argus.example/arg_live_0123456789',
      title: `Bad phone ${TEST_PHONE}`,
      status: 422,
      detail: `token arg_live_0123456789`,
      instance: `/v1/evaluate/arg_live_0123456789`,
      errors: [{ field: 'phone', code: 'invalid', message: `invalid ${TEST_PHONE}` }],
    },
  });
  const probDump = JSON.stringify(direct.problem);
  assert.equal(probDump.includes('arg_live_0123456789'), false);
  assert.equal(probDump.includes(TEST_PHONE), false);
  assert.ok(probDump.includes(REDACTED));

  // 2. Redacted cause preserves safe uppercase system error code (e.g. ECONNREFUSED) while dropping secret codes.
  const secretCode = 'SUPER_SECRET_KEY_VALUE';
  const netErr = Object.assign(new Error(`connect ECONNREFUSED ${TEST_API_KEY}`), { code: 'ECONNREFUSED' });
  const outerErr = Object.assign(new TypeError('fetch failed', { cause: netErr }), { code: secretCode });
  const c1 = new ArgusClient(
    { ...CONFIG, hmacSecret: secretCode },
    {
      logger: {},
      fetch: async () => {
        throw outerErr;
      },
    },
  );
  const d1 = await c1.evaluateOtpSend({ ip: TEST_IP });
  const serialized = d1.error?.toJSON() as { cause?: { code?: string; cause?: { code?: string } } };
  assert.equal((d1.error?.cause as Error & { code?: string })?.code, undefined, 'configured secret must not survive in code');
  assert.equal(
    ((d1.error?.cause as Error | undefined)?.cause as (Error & { code?: string }) | undefined)?.code,
    'ECONNREFUSED',
  );
  assert.equal(serialized.cause?.code, undefined);
  assert.equal(serialized.cause?.cause?.code, 'ECONNREFUSED');

  // 3. Early caller abort with TimeoutError preserves CallerAbortError.isTimeout and logs at warn (not debug).
  const logs = new LogCollector();
  const c2 = new ArgusClient(
    { ...CONFIG, evalTimeoutMs: 2_000 },
    {
      logger: logs,
      fetch: (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
        }),
    },
  );
  const ac = new AbortController();
  const timeoutReason = new Error('caller deadline');
  timeoutReason.name = 'TimeoutError';
  setTimeout(() => ac.abort(timeoutReason), 15);
  const canceled = await c2.evaluateOtpSend({ ip: TEST_IP }, { signal: ac.signal });
  assert.equal(canceled.failOpenReason, Reasons.Canceled);
  assert.equal(logs.count('warn', 'ended by the caller signal'), 1);
  assert.equal(logs.count('debug', 'ended by the caller signal'), 0);
});

function gatedOutcomeClient(): { client: ArgusClient; stats: { active: number; calls: number }; release: () => void } {
  const stats = { active: 0, calls: 0 };
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const client = new ArgusClient(
    { ...CONFIG, eventsTimeoutMs: 10_000 },
    {
      logger: {},
      fetch: async () => {
        stats.calls += 1;
        stats.active += 1;
        await gate;
        stats.active -= 1;
        return new Response(ACCEPTED_BODY, { status: 202 });
      },
    },
  );
  for (let i = 0; i < 40; i += 1) {
    assert.equal(client.recordOutcomeAsync({ decisionId: TEST_DECISION_ID, type: OutcomeTypes.OtpVerify }), true);
  }
  return { client, stats, release };
}

test('a timed-out shutdown() keeps the queue while another shutdown() is still waiting for it', async () => {
  const { client, stats, release } = gatedOutcomeClient();
  const patient = client.shutdown();
  assert.equal(await client.shutdown(10), false);
  assert.equal(client.droppedOutcomes, 0);
  release();
  assert.equal(await patient, true);
  assert.equal(stats.calls, 40);
});

test('outcomes dropped by a timed-out shutdown() no longer count as pending', async () => {
  const { client, stats, release } = gatedOutcomeClient();
  assert.equal(await client.shutdown(10), false);
  assert.equal(client.droppedOutcomes, 24);
  release();
  assert.equal(await client.shutdown(2_000), true);
  assert.equal(stats.calls, 16);
});

test('hostile store errors, free-form error codes and doctor network failures stay safe', async () => {
  const hostile = throwingGetter();
  const breakerStore: BreakerStore = {
    load: async () => {
      throw hostile;
    },
    addFailure: async () => 1,
    clearFailures: async () => {},
    open: async () => {},
  };
  const allow = new ArgusClient(CONFIG, { logger: {}, breakerStore, fetch: async () => new Response(ALLOW_BODY) });
  assert.equal((await allow.evaluateOtpSend({ ip: TEST_IP })).failOpen, false);

  const failing = new ArgusClient(CONFIG, {
    logger: {},
    fetch: async () => {
      throw Object.assign(new Error('x'), { code: 'user@example.com' });
    },
  });
  const { error } = await failing.evaluateOtpSend({ ip: TEST_IP });
  assert.equal((error?.cause as { code?: string } | undefined)?.code, undefined);

  let out = '';
  await runDoctorCli(['--json', '--base-url', 'http://127.0.0.1:1/arg_live_0123456789'], {
    env: {},
    stdout: (s) => {
      out += s;
    },
  });
  assert.match(out, /No usable answer from/);
  assert.equal(out.includes('arg_live_0123456789'), false);
});
