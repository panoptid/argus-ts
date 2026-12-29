import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assessClockSkew,
  DOCTOR_JSON_SCHEMA_VERSION,
  DOCTOR_SDK_NAME,
  percentile,
  PROBE_PATH,
  recommendTimeouts,
  runDoctorCli,
  type DoctorJsonReport,
} from '../src/cli/doctor.js';
import { VERSION } from '../src/index.js';
import { StubServer, TEST_API_KEY } from './helpers.js';

async function execCli(
  argv: readonly string[],
  env: Record<string, string | undefined> = {},
  extra: { probeTimeoutMs?: number } = {},
): Promise<{ code: number; stdout: string; stderr: string }> {
  let stdout = '';
  let stderr = '';
  const code = await runDoctorCli(argv, {
    env,
    stdout: (chunk) => {
      stdout += chunk;
    },
    stderr: (chunk) => {
      stderr += chunk;
    },
    samplePauseMs: 0,
    ...(extra.probeTimeoutMs !== undefined ? { probeTimeoutMs: extra.probeTimeoutMs } : {}),
  });
  return { code, stdout, stderr };
}

test('argus-doctor --no-network --json passes local checks and outputs canonical schema v2 JSON', async () => {
  const secret = 's3'.repeat(32);
  const { code, stdout, stderr } = await execCli(['--no-network', '--json'], {
    ARGUS_HMAC_SECRET: secret,
  });

  assert.equal(code, 0, stderr);
  const report = JSON.parse(stdout) as DoctorJsonReport;
  assert.deepEqual(Object.keys(report).sort(), ['base_url', 'checks', 'ok', 'schema_version', 'sdk', 'version']);
  assert.equal(report.schema_version, DOCTOR_JSON_SCHEMA_VERSION);
  assert.equal(report.sdk, DOCTOR_SDK_NAME);
  assert.equal(report.ok, true);
  assert.equal(report.version, VERSION);
  assert.equal(report.base_url, 'https://api.panoptid.online');
  assert.equal('latency_ms' in report, false);
  assert.equal('recommended_timeouts_ms' in report, false);
  assert.equal(stdout.includes(secret), false);

  const ids = new Map(report.checks.map((c) => [c.id, c]));
  assert.equal(ids.get('runtime')?.status, 'ok');
  assert.equal(ids.get('hmac')?.status, 'ok');
  assert.equal(ids.get('hmac-secret')?.status, 'ok');
  assert.equal(ids.get('config')?.status, 'ok');
  assert.equal(ids.get('network')?.status, 'info');
});

test('argus-doctor verifies healthy endpoint, latency, API key, org sanitization, and clock skew', async () => {
  const server = new StubServer((req, res) => {
    if (req.url !== PROBE_PATH) {
      res.writeHead(404);
      res.end();
      return;
    }
    if (req.headers.authorization !== `Bearer ${TEST_API_KEY}`) {
      res.writeHead(401);
      res.end();
      return;
    }
    res.writeHead(200, {
      'Content-Type': 'application/json',
      Date: new Date().toUTCString(),
    });
    res.end(
      JSON.stringify({
        ip: '8.8.8.8',
        network: { asn: 64500, organization: 'Example\u001b]0;owned\u0007 Networks\u202e\nNext' },
        degraded_signals: [],
      }),
    );
  });
  const url = await server.start();

  try {
    const { code, stdout } = await execCli(
      ['--base-url', url, '--samples', '3'],
      { ARGUS_API_KEY: TEST_API_KEY, ARGUS_HMAC_SECRET: 'k'.repeat(64) },
    );
    assert.equal(code, 0, stdout);
    assert.ok(stdout.includes('All three HMAC-SHA256 test vectors match'));
    assert.ok(stdout.includes('6 of 6 requests were answered'));
    assert.ok(stdout.includes('API key accepted'));
    assert.ok(stdout.includes('AS64500 Example'));
    assert.ok(stdout.includes('[ OK ] clock'));
    assert.ok(stdout.includes('Recommended timeouts for this host:'));
    assert.ok(stdout.includes('evalTimeoutMs:'));
    assert.ok(stdout.includes('eventsTimeoutMs:'));
    assert.equal(stdout.includes('connectTimeoutMs:'), false);
    assert.equal(stdout.includes(TEST_API_KEY), false);
    assert.equal(stdout.includes('\u001b'), false);
    assert.equal(stdout.includes('\u202e'), false);

    // Also verify canonical schema v2 JSON with mocked network measurements.
    const jsonRes = await execCli(
      ['--base-url', url, '--samples', '3', '--json'],
      { ARGUS_API_KEY: TEST_API_KEY, ARGUS_HMAC_SECRET: 'k'.repeat(64) },
    );
    assert.equal(jsonRes.code, 0, jsonRes.stdout);
    const jsonReport = JSON.parse(jsonRes.stdout) as DoctorJsonReport;
    assert.deepEqual(
      Object.keys(jsonReport).sort(),
      ['base_url', 'checks', 'latency_ms', 'ok', 'recommended_timeouts_ms', 'schema_version', 'sdk', 'version'],
    );
    assert.equal(jsonReport.schema_version, 2);
    assert.equal(jsonReport.sdk, 'argus-ts');
    assert.equal(jsonReport.version, VERSION);
    assert.equal(jsonReport.base_url, url);
    assert.equal(jsonReport.ok, true);
    assert.deepEqual(
      Object.keys(jsonReport.latency_ms ?? {}).sort(),
      ['cold_connect_p95', 'cold_total_p95', 'keep_alive_p95'],
    );
    assert.deepEqual(
      Object.keys(jsonReport.recommended_timeouts_ms ?? {}).sort(),
      ['connect_timeout', 'eval_timeout', 'events_timeout'],
    );
    assert.equal(typeof jsonReport.latency_ms?.cold_connect_p95, 'number');
    assert.equal(typeof jsonReport.latency_ms?.cold_total_p95, 'number');
    assert.equal(typeof jsonReport.latency_ms?.keep_alive_p95, 'number');
    assert.equal(typeof jsonReport.recommended_timeouts_ms?.connect_timeout, 'number');
    assert.equal(typeof jsonReport.recommended_timeouts_ms?.eval_timeout, 'number');
    assert.equal(typeof jsonReport.recommended_timeouts_ms?.events_timeout, 'number');
  } finally {
    await server.close();
  }
});

test('argus-doctor reports wrong key, clock skew >5m, 404, redirect, and redacts credentials in bad URL', async () => {
  // Bad URL with credentials and query string: must redact and fail config.
  const badUrlRes = await execCli(
    ['--no-network', '--json', '--base-url', 'http://user:hunter2@example.com/v1?secret=xyz'],
    { ARGUS_HMAC_SECRET: 'short' },
  );
  assert.equal(badUrlRes.code, 1);
  assert.equal(badUrlRes.stdout.includes('hunter2'), false);
  assert.equal(badUrlRes.stdout.includes('secret=xyz'), false);
  const badReport = JSON.parse(badUrlRes.stdout) as DoctorJsonReport;
  assert.equal(badReport.schema_version, 2);
  assert.equal(badReport.sdk, 'argus-ts');
  assert.equal(badReport.ok, false);
  assert.ok(badReport.base_url.includes('[REDACTED]'));

  // Clock skewed by 10 minutes + wrong key.
  const skewedServer = new StubServer((_req, res) => {
    res.writeHead(401, {
      Date: new Date(Date.now() - 10 * 60 * 1000).toUTCString(),
    });
    res.end();
  });
  const skewedUrl = await skewedServer.start();
  try {
    const res = await execCli(
      ['--base-url', skewedUrl, '--samples', '3', '--json'],
      { ARGUS_API_KEY: 'wrong-key-value' },
    );
    assert.equal(res.code, 1);
    assert.equal(res.stdout.includes('wrong-key-value'), false);
    const rep = JSON.parse(res.stdout) as DoctorJsonReport;
    assert.equal(rep.schema_version, 2);
    assert.equal(rep.sdk, 'argus-ts');
    const byId = new Map(rep.checks.map((c) => [c.id, c]));
    assert.equal(byId.get('api-key')?.status, 'fail');
    assert.equal(byId.get('clock')?.status, 'fail');
  } finally {
    await skewedServer.close();
  }
});

test('argus-doctor handles spaced apiKey cleanly in --json, enforces total probe deadline, and sanitizes CLI stderr', async () => {
  // 1. Spaced apiKey must never crash with uncaught InvalidConfigError (both --no-network and networked).
  const spacedOffline = await execCli(
    ['--no-network', '--json'],
    { ARGUS_API_KEY: 'arg_live bad key' },
  );
  assert.equal(spacedOffline.code, 1);
  assert.equal(spacedOffline.stdout.includes('arg_live bad key'), false);
  const offlineReport = JSON.parse(spacedOffline.stdout) as DoctorJsonReport;
  assert.equal(offlineReport.ok, false);
  assert.equal(offlineReport.checks.find((c) => c.id === 'config')?.status, 'fail');

  const okServer = new StubServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json', Date: new Date().toUTCString() });
    res.end(JSON.stringify({ ip: '8.8.8.8', degraded_signals: [] }));
  });
  const okUrl = await okServer.start();
  try {
    const spacedOnline = await execCli(
      ['--base-url', okUrl, '--samples', '3', '--json'],
      { ARGUS_API_KEY: 'my spaced secret key' },
    );
    assert.equal(spacedOnline.code, 1);
    assert.equal(spacedOnline.stdout.includes('my spaced secret key'), false);
    const onlineReport = JSON.parse(spacedOnline.stdout) as DoctorJsonReport;
    assert.equal(onlineReport.schema_version, 2);
    assert.equal(onlineReport.ok, false);
    const configChecks = onlineReport.checks.filter((c) => c.id === 'config');
    assert.equal(configChecks.length, 1);
    assert.equal(configChecks[0]?.status, 'fail');
  } finally {
    await okServer.close();
  }

  // 2. Trickle server sending 1 byte every 25ms must fail via total probe deadline (not hang forever on idle timeout).
  const intervals = new Set<ReturnType<typeof setInterval>>();
  const trickleServer = new StubServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.write('{');
    const iv = setInterval(() => {
      if (res.destroyed || res.writableEnded) {
        clearInterval(iv);
        intervals.delete(iv);
        return;
      }
      res.write(' ');
    }, 25);
    intervals.add(iv);
    res.on('close', () => {
      clearInterval(iv);
      intervals.delete(iv);
    });
  });
  const trickleUrl = await trickleServer.start();
  try {
    const started = Date.now();
    const trickleRes = await execCli(
      ['--base-url', trickleUrl, '--samples', '3', '--json'],
      {},
      { probeTimeoutMs: 120 },
    );
    const elapsed = Date.now() - started;
    assert.equal(trickleRes.code, 1);
    assert.ok(elapsed < 2_500, `trickle probe exceeded total deadline guard (${elapsed}ms)`);
    const trickleReport = JSON.parse(trickleRes.stdout) as DoctorJsonReport;
    const netCheck = trickleReport.checks.find((c) => c.id === 'network');
    assert.equal(netCheck?.status, 'fail');
    assert.match(netCheck?.message ?? '', /deadline exceeded/i);
  } finally {
    for (const iv of intervals) {
      clearInterval(iv);
    }
    await trickleServer.close();
  }

  // 3. CLI stderr sanitization: --samples invalid value & unexpected flag=secret value.
  const badSamples = await execCli(['--samples', 'bad\u001b[31m\u202Earg_live_0123456789']);
  assert.equal(badSamples.code, 2);
  assert.equal(badSamples.stderr.includes('\u001b'), false);
  assert.equal(badSamples.stderr.includes('\u202E'), false);
  assert.equal(badSamples.stderr.includes('arg_live_0123456789'), false);

  const secretFlag = await execCli(['--unknown-flag\u001b[31m\u202E=super_secret_value_123']);
  assert.equal(secretFlag.code, 2);
  assert.equal(secretFlag.stderr.includes('super_secret_value_123'), false);
  assert.equal(secretFlag.stderr.includes('\u001b'), false);
  assert.equal(secretFlag.stderr.includes('\u202E'), false);
});

test('argus-doctor CLI flags --version, --help, and usage errors return expected exit codes', async () => {
  const ver = await execCli(['--version']);
  assert.equal(ver.code, 0);
  assert.equal(ver.stdout, `argus-doctor ${VERSION}\n`);

  const help = await execCli(['--help']);
  assert.equal(help.code, 0);
  assert.ok(help.stdout.includes('--base-url'));
  assert.ok(help.stdout.includes('--no-network'));

  for (const badArgs of [['--unknown'], ['--samples', 'many'], ['positional-arg'], ['--base-url']]) {
    const r = await execCli(badArgs);
    assert.equal(r.code, 2, `badArgs=${JSON.stringify(badArgs)}`);
  }
});

test('recommendTimeouts, assessClockSkew, and percentile match cross-SDK parity', () => {
  assert.deepEqual(recommendTimeouts({ coldConnectP95: 5, coldTotalP95: 10, keepAliveP95: 3 }), {
    connectTimeoutMs: 300,
    evalTimeoutMs: 500,
    eventsTimeoutMs: 1000,
  });
  assert.deepEqual(recommendTimeouts({ coldConnectP95: 430, coldTotalP95: 640, keepAliveP95: 210 }), {
    connectTimeoutMs: 650,
    evalTimeoutMs: 800,
    eventsTimeoutMs: 1600,
  });
  assert.deepEqual(recommendTimeouts({ coldConnectP95: 20000, coldTotalP95: 30000, keepAliveP95: 9000 }), {
    connectTimeoutMs: 10000,
    evalTimeoutMs: 10000,
    eventsTimeoutMs: 10000,
  });

  assert.equal(assessClockSkew(0).status, 'ok');
  assert.equal(assessClockSkew(-90_000).status, 'ok');
  assert.equal(assessClockSkew(3 * 60_000).status, 'warn');
  assert.equal(assessClockSkew(5 * 60_000 + 1_000).status, 'fail');

  const values = Array.from({ length: 20 }, (_, i) => 20 - i);
  assert.equal(percentile(values, 50), 10);
  assert.equal(percentile(values, 95), 19);
  assert.equal(percentile(values, 100), 20);
  assert.equal(percentile([], 95), 0);
});

test('argus-doctor records probe HTTP status codes and emits network: warn when no probe returns 2xx/401', async () => {
  for (const statusCode of [503, 404, 302, 429]) {
    const server = new StubServer((_req, res) => {
      const headers: Record<string, string> = {
        Date: new Date().toUTCString(),
        ...(statusCode === 302 ? { Location: 'https://api.panoptid.online/v1/netintel/8.8.8.8' } : {}),
      };
      res.writeHead(statusCode, headers);
      res.end();
    });
    const url = await server.start();
    try {
      const res = await execCli(
        ['--base-url', url, '--samples', '3', '--json'],
        { ARGUS_API_KEY: TEST_API_KEY },
      );
      const report = JSON.parse(res.stdout) as DoctorJsonReport;
      const byId = new Map(report.checks.map((c) => [c.id, c]));
      const netCheck = byId.get('network');
      assert.equal(netCheck?.status, 'warn', `HTTP ${statusCode} probes must emit network: warn`);
      assert.ok(
        netCheck?.message.includes('2xx/401') && netCheck.message.includes(`HTTP ${statusCode}`),
        `expected network warning to report HTTP ${statusCode}, got: ${netCheck?.message}`,
      );
    } finally {
      await server.close();
    }
  }

  // HTTP 401 without an API key is an expected probe response: network stays ok.
  const authChallengeServer = new StubServer((_req, res) => {
    res.writeHead(401, { Date: new Date().toUTCString() });
    res.end();
  });
  const authChallengeUrl = await authChallengeServer.start();
  try {
    const res = await execCli(['--base-url', authChallengeUrl, '--samples', '3', '--json']);
    assert.equal(res.code, 0, res.stdout);
    const report = JSON.parse(res.stdout) as DoctorJsonReport;
    const byId = new Map(report.checks.map((c) => [c.id, c]));
    assert.equal(byId.get('network')?.status, 'ok');
    assert.equal(byId.get('api-key')?.status, 'info');
  } finally {
    await authChallengeServer.close();
  }
});
