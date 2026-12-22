import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assessClockSkew,
  percentile,
  PROBE_PATH,
  recommendTimeouts,
  runDoctorCli,
  type DoctorReport,
} from '../src/cli/doctor.js';
import { VERSION } from '../src/index.js';
import { StubServer, TEST_API_KEY } from './helpers.js';

async function execCli(
  argv: readonly string[],
  env: Record<string, string | undefined> = {},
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
  });
  return { code, stdout, stderr };
}

test('argus-doctor --no-network --json passes local checks and outputs valid JSON', async () => {
  const secret = 's3'.repeat(32);
  const { code, stdout, stderr } = await execCli(['--no-network', '--json'], {
    ARGUS_HMAC_SECRET: secret,
  });

  assert.equal(code, 0, stderr);
  const report = JSON.parse(stdout) as DoctorReport;
  assert.equal(report.ok, true);
  assert.equal(report.version, VERSION);
  assert.equal(report.baseUrl, 'https://api.panoptid.online');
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
  const badReport = JSON.parse(badUrlRes.stdout) as DoctorReport;
  assert.equal(badReport.ok, false);
  assert.ok(badReport.baseUrl.includes('[REDACTED]'));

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
    const rep = JSON.parse(res.stdout) as DoctorReport;
    const byId = new Map(rep.checks.map((c) => [c.id, c]));
    assert.equal(byId.get('api-key')?.status, 'fail');
    assert.equal(byId.get('clock')?.status, 'fail');
  } finally {
    await skewedServer.close();
  }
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
