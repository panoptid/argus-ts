import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

test('dual ESM and CJS builds plus argus-doctor CLI work cleanly after build', async () => {
  const esmRoot = path.join(REPO_ROOT, 'dist', 'esm', 'index.js');
  const cjsRoot = path.join(REPO_ROOT, 'dist', 'cjs', 'index.js');
  const doctorBin = path.join(REPO_ROOT, 'dist', 'esm', 'cli', 'argus-doctor.js');

  if (!fs.existsSync(esmRoot) || !fs.existsSync(cjsRoot)) {
    // Allow `pnpm test` standalone without prior build, while CI always runs build before test.
    return;
  }

  // Verify ESM root & adapters.
  const esmMod = (await import(pathToFileURL(esmRoot).href)) as Record<string, unknown>;
  assert.equal(typeof esmMod.ArgusClient, 'function');
  assert.equal(typeof esmMod.EntityHasher, 'function');
  assert.equal(esmMod.VERSION, '2.0.0');
  const esmChannels = esmMod.Channels as Record<string, string>;
  assert.equal(esmChannels.Telegram, 'telegram');
  assert.equal(esmChannels.FlashCall, 'flashcall');
  assert.equal(esmChannels.Zalo, 'zalo');
  assert.equal('Web' in esmChannels, false);
  assert.equal('Mobile' in esmChannels, false);

  for (const adapter of ['express', 'fastify', 'nestjs']) {
    const adapterPath = path.join(REPO_ROOT, 'dist', 'esm', 'adapters', `${adapter}.js`);
    const mod = (await import(pathToFileURL(adapterPath).href)) as Record<string, unknown>;
    assert.ok(Object.keys(mod).length > 0, `ESM adapter ${adapter} exported symbols`);
  }

  // Verify CJS root & adapters.
  const require = createRequire(import.meta.url);
  const cjsMod = require(cjsRoot) as Record<string, unknown>;
  assert.equal(typeof cjsMod.ArgusClient, 'function');
  assert.equal(typeof cjsMod.EntityHasher, 'function');
  assert.equal(cjsMod.VERSION, '2.0.0');
  const cjsChannels = cjsMod.Channels as Record<string, string>;
  assert.equal(cjsChannels.Telegram, 'telegram');
  assert.equal(cjsChannels.FlashCall, 'flashcall');
  assert.equal(cjsChannels.Zalo, 'zalo');
  assert.equal('Web' in cjsChannels, false);
  assert.equal('Mobile' in cjsChannels, false);

  for (const adapter of ['express', 'fastify', 'nestjs']) {
    const adapterPath = path.join(REPO_ROOT, 'dist', 'cjs', 'adapters', `${adapter}.js`);
    const mod = require(adapterPath) as Record<string, unknown>;
    assert.ok(Object.keys(mod).length > 0, `CJS adapter ${adapter} exported symbols`);
  }

  // Verify argus-doctor binary runs with --no-network --json and matches canonical schema v2.
  const { stdout } = await execFileAsync(process.execPath, [doctorBin, '--no-network', '--json']);
  const report = JSON.parse(stdout) as {
    schema_version: number;
    sdk: string;
    version: string;
    base_url: string;
    ok: boolean;
  };
  assert.equal(report.schema_version, 2);
  assert.equal(report.sdk, 'argus-ts');
  assert.equal(report.ok, true);
  assert.equal(report.version, '2.0.0');
  assert.equal(report.base_url, 'https://api.panoptid.online');
});

test('cross-module ArgusClient (ESM <-> CJS) is recognized by ArgusService via symbol brand', async () => {
  const esmRoot = path.join(REPO_ROOT, 'dist', 'esm', 'index.js');
  const cjsRoot = path.join(REPO_ROOT, 'dist', 'cjs', 'index.js');
  const esmNest = path.join(REPO_ROOT, 'dist', 'esm', 'adapters', 'nestjs.js');
  const cjsNest = path.join(REPO_ROOT, 'dist', 'cjs', 'adapters', 'nestjs.js');

  if (!fs.existsSync(esmRoot) || !fs.existsSync(cjsRoot)) {
    return;
  }

  const esmMod = (await import(pathToFileURL(esmRoot).href)) as {
    ArgusClient: new (cfg: { disabled: boolean }) => { evaluateOtpSend: (i: { ip: string }) => Promise<{ isAllowed(): boolean }> };
    isArgusClient: (v: unknown) => boolean;
  };
  const esmNestMod = (await import(pathToFileURL(esmNest).href)) as {
    ArgusService: new (client: unknown) => { client: unknown; evaluateOtpSend: (i: { ip: string }) => Promise<{ isAllowed(): boolean }> };
  };

  const require = createRequire(import.meta.url);
  const cjsMod = require(cjsRoot) as typeof esmMod;
  const cjsNestMod = require(cjsNest) as typeof esmNestMod;

  const cjsClient = new cjsMod.ArgusClient({ disabled: true });
  const esmClient = new esmMod.ArgusClient({ disabled: true });

  // Sanity check: dual-package constructors are distinct, yet symbol brand bridges them.
  assert.notEqual(esmMod.ArgusClient, cjsMod.ArgusClient);
  assert.equal(esmMod.isArgusClient(cjsClient), true);
  assert.equal(cjsMod.isArgusClient(esmClient), true);

  const esmServiceWrappingCjs = new esmNestMod.ArgusService(cjsClient);
  assert.equal(esmServiceWrappingCjs.client, cjsClient);
  assert.equal((await esmServiceWrappingCjs.evaluateOtpSend({ ip: '203.0.113.42' })).isAllowed(), true);

  const cjsServiceWrappingEsm = new cjsNestMod.ArgusService(esmClient);
  assert.equal(cjsServiceWrappingEsm.client, esmClient);
  assert.equal((await cjsServiceWrappingEsm.evaluateOtpSend({ ip: '203.0.113.42' })).isAllowed(), true);
});

test('await client.shutdown() without timeout keeps event loop alive through 250ms retry pause (ESM and CJS)', async () => {
  const esmRoot = path.join(REPO_ROOT, 'dist', 'esm', 'index.js');
  const cjsRoot = path.join(REPO_ROOT, 'dist', 'cjs', 'index.js');

  if (!fs.existsSync(esmRoot) || !fs.existsSync(cjsRoot)) {
    return;
  }

  const esmScript = `
    import { ArgusClient, OutcomeTypes } from ${JSON.stringify(pathToFileURL(esmRoot).href)};
    let calls = 0;
    let markFirstFailed;
    const firstFailed = new Promise((r) => { markFirstFailed = r; });
    const client = new ArgusClient(
      {
        baseUrl: 'http://127.0.0.1:1',
        apiKey: 'test-api-key-0123456789abcdef',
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
            throw new Error('simulated transport failure');
          }
          return new Response(JSON.stringify({ accepted: true, deduplicated: false }), {
            status: 202,
            headers: { 'Content-Type': 'application/json' },
          });
        },
      },
    );
    client.recordOutcomeAsync({
      decisionId: '019b8a14-c210-7d3e-8b1a-4f9e2c1108ab',
      type: OutcomeTypes.OtpVerify,
    });
    await firstFailed;
    // Wait until the 250ms retry timer is already scheduled and unref'd before calling shutdown().
    await new Promise((r) => setTimeout(r, 30));
    const drained = await client.shutdown();
    process.stdout.write(JSON.stringify({ drained, calls, dropped: client.droppedOutcomes, afterShutdown: true }));
  `;

  const cjsScript = `
    const { ArgusClient, OutcomeTypes } = require(${JSON.stringify(cjsRoot)});
    (async () => {
      let calls = 0;
      let markFirstFailed;
      const firstFailed = new Promise((r) => { markFirstFailed = r; });
      const client = new ArgusClient(
        {
          baseUrl: 'http://127.0.0.1:1',
          apiKey: 'test-api-key-0123456789abcdef',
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
              throw new Error('simulated transport failure');
            }
            return new Response(JSON.stringify({ accepted: true, deduplicated: false }), {
              status: 202,
              headers: { 'Content-Type': 'application/json' },
            });
          },
        },
      );
      client.recordOutcomeAsync({
        decisionId: '019b8a14-c210-7d3e-8b1a-4f9e2c1108ab',
        type: OutcomeTypes.OtpVerify,
      });
      await firstFailed;
      await new Promise((r) => setTimeout(r, 30));
      const drained = await client.shutdown();
      process.stdout.write(JSON.stringify({ drained, calls, dropped: client.droppedOutcomes, afterShutdown: true }));
    })();
  `;

  for (const [label, args] of [
    ['ESM', ['--input-type=module', '-e', esmScript]],
    ['CJS', ['-e', cjsScript]],
  ] as const) {
    const { stdout } = await execFileAsync(process.execPath, [...args], { timeout: 20_000 });
    assert.notEqual(stdout.trim(), '', `${label}: process exited early before shutdown() resolved`);
    const parsed = JSON.parse(stdout) as {
      drained: boolean;
      calls: number;
      dropped: number;
      afterShutdown: boolean;
    };
    assert.deepEqual(
      parsed,
      { drained: true, calls: 2, dropped: 0, afterShutdown: true },
      `${label}: shutdown() without timeout must drain retry`,
    );
  }
});
