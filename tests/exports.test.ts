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
  assert.equal(esmMod.VERSION, '1.0.0');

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
  assert.equal(cjsMod.VERSION, '1.0.0');

  for (const adapter of ['express', 'fastify', 'nestjs']) {
    const adapterPath = path.join(REPO_ROOT, 'dist', 'cjs', 'adapters', `${adapter}.js`);
    const mod = require(adapterPath) as Record<string, unknown>;
    assert.ok(Object.keys(mod).length > 0, `CJS adapter ${adapter} exported symbols`);
  }

  // Verify argus-doctor binary runs with --no-network --json.
  const { stdout } = await execFileAsync(process.execPath, [doctorBin, '--no-network', '--json']);
  const report = JSON.parse(stdout) as { ok: boolean; version: string };
  assert.equal(report.ok, true);
  assert.equal(report.version, '1.0.0');
});
