import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { isValidContextKey, isValidContextValue, sanitizeContext } from '../src/context.js';
import { ArgusClient } from '../src/index.js';
import type { ArgusLogger } from '../src/redact.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const FIXTURE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'context_cases.json');

interface ContextCasesFile {
  schema_version: number;
  valid_pairs: Array<{ key: string; value: string }>;
  hard_wire_errors: Array<{ name: string; key: string; value: string; code: string }>;
  soft_scrub_rejected: Array<{ name: string; key: string; value: string; reason: string }>;
  sdk_normalization_cases: Array<{
    name: string;
    input: Record<string, string>;
    expected: Record<string, string> | null;
    dropped: number;
  }>;
}

const fixture = JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf8')) as ContextCasesFile;

test('context shared vectors match canonical contract', () => {
  assert.equal(fixture.schema_version, 1);

  for (const tc of fixture.valid_pairs) {
    const res = sanitizeContext({ [tc.key]: tc.value });
    assert.equal(res.dropped, 0, `valid ${tc.key}=${tc.value}`);
    assert.equal(res.isMap, false);
    assert.ok(res.clean, `valid ${tc.key}=${tc.value}`);
    assert.deepEqual({ ...res.clean }, { [tc.key]: tc.value });
  }

  for (const tc of fixture.hard_wire_errors) {
    assert.equal(isValidContextKey(tc.key) && isValidContextValue(tc.value), false, `hard ${tc.name}`);
  }

  for (const tc of fixture.soft_scrub_rejected) {
    const res = sanitizeContext({ [tc.key]: tc.value, brand: 'acme' });
    assert.equal(res.dropped, 1, `soft ${tc.name}`);
    assert.deepEqual(res.clean ? { ...res.clean } : undefined, { brand: 'acme' }, `soft ${tc.name}`);
  }

  for (const tc of fixture.sdk_normalization_cases) {
    const res = sanitizeContext(tc.input);
    assert.equal(res.dropped, tc.dropped, `sdk ${tc.name}`);
    assert.deepEqual(res.clean ? { ...res.clean } : null, tc.expected, `sdk ${tc.name}`);
  }
});

test('context sanitizes prototype keys, Maps, and non-string values safely', () => {
  const protoInput: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  protoInput['constructor'] = 'safe';
  protoInput['toString'] = 'safe';
  protoInput['__proto__'] = 'ignored';
  protoInput['brand'] = 123;
  protoInput['flow'] = 'signup';

  const res = sanitizeContext(protoInput);
  assert.equal(res.isMap, false);
  assert.equal(res.dropped, 2); // __proto__ fails syntax, brand is non-string
  assert.equal(Object.getPrototypeOf(res.clean), null);
  assert.deepEqual({ ...res.clean }, {
    constructor: 'safe',
    flow: 'signup',
    tostring: 'safe',
  });

  const mapRes = sanitizeContext(new Map([['brand', 'acme']]));
  assert.equal(mapRes.isMap, true);
  assert.equal(mapRes.clean, undefined);
  assert.equal(mapRes.dropped, 1);
});

test('ArgusClient sends sanitized attributes.context and never logs rejected key names', async () => {
  const logs: Array<{ level: string; message: string; context?: Record<string, unknown> }> = [];
  let sentBody: Record<string, unknown> | undefined;
  const logger: ArgusLogger = {
    log: (level, message, context) => {
      logs.push(context !== undefined ? { level, message, context } : { level, message });
    },
  };

  const client = new ArgusClient(
    {
      baseUrl: 'https://api.example.com',
      apiKey: 'arg_test_key_0000001',
      hmacSecret: 'test-hmac-secret',
    },
    {
      logger,
      fetch: async (_url, init) => {
        sentBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(
          JSON.stringify({ decision_id: '019400d6-5c00-7000-8000-000000000001', decision: 'allow' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    },
  );

  const d1 = await client.evaluateOtpSend({
    ip: '203.0.113.10',
    context: { Brand: 'Acme', secret_custom_key: 'arg_live_12345678' },
  });
  assert.equal(d1.failOpen, false);
  assert.deepEqual(sentBody?.attributes, { context: { brand: 'acme' } });
  const serializedLogs = JSON.stringify(logs);
  assert.equal(serializedLogs.includes('secret_custom_key'), false);
  assert.equal(serializedLogs.includes('arg_live_12345678'), false);

  await client.evaluateOtpSend({
    ip: '203.0.113.10',
    context: { sms_code: '482910' },
  });
  assert.equal('attributes' in (sentBody ?? {}), false);

  const mapLogs: Array<{ level: string; message: string }> = [];
  const mapClient = new ArgusClient(
    {
      baseUrl: 'https://api.example.com',
      apiKey: 'arg_test_key_0000001',
      hmacSecret: 'test-hmac-secret',
    },
    {
      logger: {
        log: (level, message) => {
          mapLogs.push({ level, message });
        },
      },
      fetch: async (_url, init) => {
        sentBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return new Response(
          JSON.stringify({ decision_id: '019400d6-5c00-7000-8000-000000000001', decision: 'allow' }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      },
    },
  );
  await mapClient.evaluateOtpSend({
    ip: '203.0.113.10',
    context: new Map([['brand', 'acme']]) as unknown as Readonly<Record<string, string>>,
  });
  assert.equal('attributes' in (sentBody ?? {}), false);
  assert.ok(mapLogs.some((l) => l.message.includes('plain object')));
});
