import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  ArgusClient,
  type ArgusClientOptions,
  type ArgusConfig,
  type ArgusLogger,
  type Clock,
  type LogLevel,
} from '../src/index.js';

export const TEST_API_KEY = 'test-api-key-0123456789abcdef';
export const TEST_HMAC_SECRET = 'argus-example-hmac-secret-change-me';
export const TEST_DECISION_ID = '019b8a14-c210-7d3e-8b1a-4f9e2c1108ab';
export const TEST_PHONE = '+12025550100';
export const TEST_ACCOUNT = 'user_42@example.com';
export const TEST_DEVICE = 'dev-9f8e7d6c';
export const TEST_IP = '203.0.113.42';

export const GOLDEN_PHONE_HASH = 'v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5';
export const GOLDEN_ACCOUNT_HASH = 'v1:cd271772dee1fafb508a3abb967eae72dd6d4171d15cb573327a8a9849e5280a';
export const GOLDEN_DEVICE_HASH = 'v1:7dec0f52d9b95fb4ad69a735d617dea3776e6d5cb8b82d688014668d2cc80649';

export const ALLOW_BODY = JSON.stringify({
  decision_id: TEST_DECISION_ID,
  decision: 'allow',
  ruleset_version: '2026-12-11.1',
  reasons: [],
  shadow: { decision: 'allow', matched_rules: [] },
  degraded: false,
  degraded_components: [],
  degraded_signals: [],
  enrichment: {},
});

export const ACCEPTED_BODY = JSON.stringify({ accepted: true, deduplicated: false });

export class FakeClock implements Clock {
  #nowMs: number;

  constructor(initialMs = Date.UTC(2026, 11, 20, 12, 0, 0)) {
    this.#nowMs = initialMs;
  }

  now(): number {
    return this.#nowMs;
  }

  advance(ms: number): void {
    this.#nowMs += ms;
  }
}

export interface LogRecord {
  readonly level: LogLevel;
  readonly message: string;
  readonly context?: Record<string, unknown>;
}

export class LogCollector implements ArgusLogger {
  readonly records: LogRecord[] = [];

  log(level: LogLevel, message: string, context?: Record<string, unknown>): void {
    this.records.push({
      level,
      message,
      ...(context !== undefined ? { context } : {}),
    });
  }

  count(level: LogLevel, textSubstring = ''): number {
    return this.records.filter((r) => {
      if (r.level !== level) {
        return false;
      }
      if (textSubstring === '') {
        return true;
      }
      return JSON.stringify(r).includes(textSubstring);
    }).length;
  }

  dump(): string {
    return JSON.stringify(this.records);
  }
}

export interface RecordedRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly body: string;
}

export type StubHandler = (
  req: http.IncomingMessage,
  res: http.ServerResponse,
  body: string,
) => void | Promise<void>;

export function jsonReply(
  status: number,
  body: string,
  extraHeaders: Record<string, string> = {},
): StubHandler {
  return (_req, res) => {
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      ...extraHeaders,
    });
    res.end(body);
  };
}

export class StubServer {
  readonly #server: http.Server;
  #handler: StubHandler;
  readonly requests: RecordedRequest[] = [];
  url = '';

  constructor(handler: StubHandler) {
    this.#handler = handler;
    this.#server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        this.requests.push({
          method: req.method ?? '',
          url: req.url ?? '',
          headers: { ...req.headers },
          body,
        });
        void Promise.resolve(this.#handler(req, res, body)).catch(() => {
          if (!res.headersSent) {
            res.destroy();
          }
        });
      });
    });
  }

  async start(): Promise<string> {
    await new Promise<void>((resolve) => {
      this.#server.listen(0, '127.0.0.1', resolve);
    });
    const addr = this.#server.address() as AddressInfo;
    this.url = `http://127.0.0.1:${addr.port}`;
    return this.url;
  }

  async close(): Promise<void> {
    this.#server.closeAllConnections?.();
    await new Promise<void>((resolve) => {
      this.#server.close(() => resolve());
    });
  }

  respond(handler: StubHandler): void {
    this.#handler = handler;
  }

  get count(): number {
    return this.requests.length;
  }

  last(): RecordedRequest {
    const req = this.requests[this.requests.length - 1];
    assert.ok(req, 'expected at least one HTTP request to reach stub server');
    return req;
  }
}

export interface TestFixture {
  readonly client: ArgusClient;
  readonly server: StubServer;
  readonly logs: LogCollector;
  readonly clock: FakeClock;
  close(): Promise<void>;
}

export async function createFixture(
  handler: StubHandler,
  configOverrides: Partial<ArgusConfig> = {},
  options: ArgusClientOptions = {},
): Promise<TestFixture> {
  const server = new StubServer(handler);
  const url = await server.start();
  const logs = new LogCollector();
  const clock = new FakeClock();

  const client = new ArgusClient(
    {
      baseUrl: url,
      apiKey: TEST_API_KEY,
      hmacSecret: TEST_HMAC_SECRET,
      evalTimeoutMs: 10_000,
      eventsTimeoutMs: 10_000,
      netIntelTimeoutMs: 10_000,
      ...configOverrides,
    },
    {
      logger: logs,
      clock,
      ...options,
    },
  );

  return {
    client,
    server,
    logs,
    clock,
    close: async () => {
      await client.shutdown(1_000);
      await server.close();
    },
  };
}

export function assertNoLeaks(text: string): void {
  const forbidden = [
    TEST_API_KEY,
    TEST_HMAC_SECRET,
    TEST_PHONE,
    TEST_PHONE.slice(1),
    TEST_ACCOUNT,
    TEST_DEVICE,
  ];
  for (const secret of forbidden) {
    assert.equal(text.includes(secret), false, `secret ${JSON.stringify(secret)} leaked in: ${text}`);
  }
}

export function assertStrictEvaluateBody(bodyText: string): Record<string, unknown> {
  const parsed = JSON.parse(bodyText) as Record<string, unknown>;
  const allowedTop = new Set(['event_id', 'event_type', 'occurred_at', 'ip', 'entities', 'attributes', 'signals']);
  for (const key of Object.keys(parsed)) {
    assert.ok(allowedTop.has(key), `unexpected top-level field: ${key}`);
  }
  assert.equal(typeof parsed.event_id, 'string');
  assert.ok((parsed.event_id as string).length > 0 && Buffer.byteLength(parsed.event_id as string, 'utf8') <= 128);
  assert.match(String(parsed.event_type), /^(otp\.send|auth\.login_attempt)$/);
  assert.ok(!Number.isNaN(Date.parse(String(parsed.occurred_at))));
  assert.equal(typeof parsed.ip, 'string');

  const hashPattern = /^v[1-9][0-9]*:[0-9a-f]{64}$/;
  if (parsed.entities !== undefined) {
    const entities = parsed.entities as Record<string, unknown>;
    const allowed = new Set(['phone_hash', 'account_hash', 'device_hash']);
    for (const [k, v] of Object.entries(entities)) {
      assert.ok(allowed.has(k), `unexpected entities field: ${k}`);
      assert.match(String(v), hashPattern);
    }
  }
  if (parsed.attributes !== undefined) {
    const attrs = parsed.attributes as Record<string, unknown>;
    const allowed = new Set(['phone_country_iso', 'market_country_iso', 'phone_prefix', 'channel']);
    for (const [k, v] of Object.entries(attrs)) {
      assert.ok(allowed.has(k), `unexpected attributes field: ${k}`);
      if (k === 'phone_prefix') {
        assert.match(String(v), /^\+[1-9][0-9]{1,6}$/);
      } else if (k === 'phone_country_iso' || k === 'market_country_iso') {
        assert.match(String(v), /^[A-Z]{2}$/);
      } else if (k === 'channel') {
        assert.match(String(v), /^(sms|whatsapp|voice|email|web|mobile)$/);
      }
    }
  }
  if (parsed.signals !== undefined) {
    const signals = parsed.signals as Record<string, unknown>;
    const allowed = new Set(['ja4', 'attestation']);
    for (const [k, v] of Object.entries(signals)) {
      assert.ok(allowed.has(k), `unexpected signals field: ${k}`);
      if (k === 'ja4') {
        assert.match(String(v), /^[tq][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$/);
      }
    }
  }
  return parsed;
}
