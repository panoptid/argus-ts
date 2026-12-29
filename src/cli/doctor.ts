import * as http from 'node:http';
import * as https from 'node:https';
import { performance } from 'node:perf_hooks';
import { ArgusClient } from '../client.js';
import {
  DEFAULT_BASE_URL,
  DEFAULT_CONNECT_TIMEOUT_MS,
  DEFAULT_EVAL_TIMEOUT_MS,
  DEFAULT_EVENTS_TIMEOUT_MS,
  MAX_TIMEOUT_MS,
  normalizeBaseUrl,
} from '../config.js';
import { ArgusError, InvalidConfigError } from '../errors.js';
import { EntityHasher } from '../hash.js';
import { createRedactor, redactUrl, sanitizeTerminalText } from '../redact.js';
import { VERSION } from '../version.js';

export const PROBE_IP = '8.8.8.8';
export const PROBE_PATH = `/v1/netintel/${PROBE_IP}`;
export const DOCTOR_JSON_SCHEMA_VERSION = 2;
export const DOCTOR_SDK_NAME = 'argus-ts';
const API_KEY_PATTERN = /^[\x21-\x7E]+$/;
const MAX_PROBE_BODY_BYTES = 1024 * 1024;
const PROBE_TIMEOUT_MS = MAX_TIMEOUT_MS;
const DEFAULT_SAMPLE_PAUSE_MS = 100;
const WARN_CLOCK_SKEW_MS = 2 * 60 * 1000;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;

export type CheckStatus = 'ok' | 'info' | 'warn' | 'fail';

export interface DoctorCheck {
  readonly id: string;
  readonly status: CheckStatus;
  readonly message: string;
}

export interface DoctorLatency {
  readonly coldConnectP95: number;
  readonly coldTotalP95: number;
  readonly keepAliveP95: number;
}

export interface DoctorRecommendation {
  readonly connectTimeoutMs: number;
  readonly evalTimeoutMs: number;
  readonly eventsTimeoutMs: number;
}

export interface DoctorReport {
  readonly version: string;
  readonly baseUrl: string;
  readonly ok: boolean;
  readonly checks: readonly DoctorCheck[];
  readonly latencyMs?: DoctorLatency;
  readonly recommendedTimeoutsMs?: DoctorRecommendation;
}

export interface DoctorJsonLatency {
  readonly cold_connect_p95: number;
  readonly cold_total_p95: number;
  readonly keep_alive_p95: number;
}

export interface DoctorJsonRecommendation {
  readonly connect_timeout: number;
  readonly eval_timeout: number;
  readonly events_timeout: number;
}

/**
 * Canonical cross-SDK `argus-doctor --json` schema v2 payload.
 */
export interface DoctorJsonReport {
  readonly schema_version: typeof DOCTOR_JSON_SCHEMA_VERSION;
  readonly sdk: typeof DOCTOR_SDK_NAME;
  readonly version: string;
  readonly base_url: string;
  readonly ok: boolean;
  readonly checks: readonly DoctorCheck[];
  readonly latency_ms?: DoctorJsonLatency;
  readonly recommended_timeouts_ms?: DoctorJsonRecommendation;
}

export interface DoctorOptions {
  readonly baseUrl?: string;
  readonly apiKey?: string;
  readonly hmacSecret?: string;
  readonly samples?: number;
  readonly noNetwork?: boolean;
  /** Pause in ms between probe samples (default 100; tests may pass 0). */
  readonly samplePauseMs?: number;
  /** Total deadline in ms per probe request (default 10000; tests may pass a shorter value). */
  readonly probeTimeoutMs?: number;
}

export interface ProbeSample {
  readonly startedEpochMs: number;
  readonly connectMs: number;
  readonly totalMs: number;
  readonly statusCode: number;
  readonly protocol: string;
  readonly serverTimeMs: number | undefined;
}

/**
 * Nearest-rank percentile of a list of numeric values.
 */
export function percentile(values: readonly number[], percent: number): number {
  if (values.length === 0) {
    return 0;
  }
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.ceil((percent / 100) * sorted.length);
  const index = Math.min(Math.max(rank, 1), sorted.length) - 1;
  return sorted[index] ?? 0;
}

/**
 * Derives recommended timeouts in milliseconds from cold and keep-alive p95 latencies,
 * rounded up to 50 ms steps and never below the SDK defaults.
 */
export function recommendTimeouts(latency: DoctorLatency): DoctorRecommendation {
  const bounded = (...candidates: number[]): number => {
    const peak = Math.max(...candidates);
    const rounded = Math.ceil(peak / 50) * 50;
    return Math.min(rounded, MAX_TIMEOUT_MS);
  };

  const connectTimeoutMs = bounded(DEFAULT_CONNECT_TIMEOUT_MS, 1.5 * latency.coldConnectP95);
  const evalTimeoutMs = bounded(
    DEFAULT_EVAL_TIMEOUT_MS,
    connectTimeoutMs,
    1.5 * latency.keepAliveP95,
    1.2 * latency.coldTotalP95,
  );
  const eventsTimeoutMs = bounded(DEFAULT_EVENTS_TIMEOUT_MS, 2 * evalTimeoutMs);

  return {
    connectTimeoutMs,
    evalTimeoutMs,
    eventsTimeoutMs,
  };
}

/**
 * Classifies clock skew in milliseconds against Argus's 5-minute acceptance window.
 */
export function assessClockSkew(skewMs: number): { status: CheckStatus; message: string } {
  const direction = skewMs >= 0 ? 'ahead of' : 'behind';
  const absSeconds = Math.round(Math.abs(skewMs) / 1000);
  const durationLabel =
    absSeconds >= 60 ? `${Math.floor(absSeconds / 60)}m${absSeconds % 60}s` : `${absSeconds}s`;
  const baseText = `This host is ${durationLabel} ${direction} the Argus clock; the limit is 5 minutes.`;

  if (Math.abs(skewMs) > MAX_CLOCK_SKEW_MS) {
    return {
      status: 'fail',
      message: `${baseText} Every evaluation will be rejected (422) and fail open. Synchronize the clock (NTP).`,
    };
  }
  if (Math.abs(skewMs) > WARN_CLOCK_SKEW_MS) {
    return {
      status: 'warn',
      message: `${baseText} Synchronize the clock (NTP) before it drifts further.`,
    };
  }
  return { status: 'ok', message: baseText };
}

function checkRuntime(): DoctorCheck {
  const isBun = typeof (globalThis as { Bun?: unknown }).Bun !== 'undefined';
  const label = isBun
    ? `Bun ${(globalThis as { Bun?: { version?: string } }).Bun?.version ?? 'unknown'} (${process.platform}/${process.arch})`
    : `Node.js ${process.version} (${process.platform}/${process.arch})`;

  if (!isBun) {
    const major = Number(process.versions.node.split('.')[0]);
    if (!Number.isFinite(major) || major < 20) {
      return {
        id: 'runtime',
        status: 'fail',
        message: `${label}: Node.js 20.0.0 or newer is required.`,
      };
    }
  }
  return { id: 'runtime', status: 'ok', message: label };
}

function checkHmacVectors(): DoctorCheck {
  try {
    const hasher = new EntityHasher('argus-example-hmac-secret-change-me', 'v1');
    const vectors: readonly { kind: string; got: string; want: string }[] = [
      {
        kind: 'phone',
        got: hasher.hashPhone('+12025550100'),
        want: 'v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5',
      },
      {
        kind: 'account',
        got: hasher.hashAccount('user_42@example.com'),
        want: 'v1:cd271772dee1fafb508a3abb967eae72dd6d4171d15cb573327a8a9849e5280a',
      },
      {
        kind: 'device',
        got: hasher.hashDevice('dev-9f8e7d6c'),
        want: 'v1:7dec0f52d9b95fb4ad69a735d617dea3776e6d5cb8b82d688014668d2cc80649',
      },
    ];
    for (const v of vectors) {
      if (v.got !== v.want) {
        return {
          id: 'hmac',
          status: 'fail',
          message: `The ${v.kind} test vector does not match the specification: hashing is broken on this host.`,
        };
      }
    }
    return {
      id: 'hmac',
      status: 'ok',
      message: 'All three HMAC-SHA256 test vectors match the specification.',
    };
  } catch (err) {
    return {
      id: 'hmac',
      status: 'fail',
      message: err instanceof Error ? err.message : 'HMAC-SHA256 check failed.',
    };
  }
}

function checkHmacSecret(secret: string): DoctorCheck {
  const bytes = Buffer.byteLength(secret, 'utf8');
  if (bytes === 0) {
    return {
      id: 'hmac-secret',
      status: 'info',
      message: 'ARGUS_HMAC_SECRET is not set: secret not checked.',
    };
  }
  if (secret.trim() !== secret) {
    return {
      id: 'hmac-secret',
      status: 'warn',
      message:
        'ARGUS_HMAC_SECRET starts or ends with whitespace, which is part of the secret and easily lost when copying it.',
    };
  }
  if (bytes < 32) {
    return {
      id: 'hmac-secret',
      status: 'warn',
      message: `ARGUS_HMAC_SECRET has only ${bytes} bytes. Use at least 32 random bytes: openssl rand -hex 32`,
    };
  }
  return {
    id: 'hmac-secret',
    status: 'ok',
    message: `ARGUS_HMAC_SECRET is set (${bytes} bytes).`,
  };
}

function probeOnce(
  targetUrl: URL,
  apiKey: string,
  agent: http.Agent | https.Agent,
  timeoutMs = PROBE_TIMEOUT_MS,
): Promise<ProbeSample> {
  return new Promise<ProbeSample>((resolve, reject) => {
    const isHttps = targetUrl.protocol === 'https:';
    const lib = isHttps ? https : http;
    const startedEpochMs = Date.now();
    const startPerf = performance.now();
    let connectMs = 0;
    let settled = false;
    let activeRes: http.IncomingMessage | undefined;
    let deadlineTimer: ReturnType<typeof setTimeout> | undefined;

    const clearDeadline = (): void => {
      if (deadlineTimer !== undefined) {
        clearTimeout(deadlineTimer);
        deadlineTimer = undefined;
      }
    };

    const finishErr = (err: Error): void => {
      if (!settled) {
        settled = true;
        clearDeadline();
        reject(err);
      }
    };

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': `argus-doctor/${VERSION}`,
    };
    if (apiKey !== '') {
      headers.Authorization = `Bearer ${apiKey}`;
    }

    const req = lib.request(
      targetUrl,
      {
        method: 'GET',
        agent,
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        activeRes = res;
        if (settled) {
          res.destroy();
          return;
        }
        if (connectMs === 0) {
          connectMs = Math.max(0, performance.now() - startPerf);
        }
        // Read TLS protocol while socket is still attached; res.socket may be null by 'end'.
        const rawSocket = res.socket as { getProtocol?: () => string | null } | null;
        const tlsProto = typeof rawSocket?.getProtocol === 'function' ? rawSocket.getProtocol() : null;
        const httpVer = `HTTP/${res.httpVersion}`;
        const protocol = tlsProto ? `${httpVer} and ${tlsProto}` : httpVer;

        let receivedBytes = 0;
        res.on('data', (chunk: Buffer) => {
          receivedBytes += chunk.byteLength;
          if (receivedBytes > MAX_PROBE_BODY_BYTES) {
            res.destroy(new Error('response exceeded 1 MiB'));
          }
        });
        res.on('error', (err) => finishErr(err));
        res.on('end', () => {
          if (settled) {
            return;
          }
          try {
            settled = true;
            clearDeadline();
            const totalMs = Math.max(0.01, performance.now() - startPerf);
            const dateHeader = res.headers.date;
            const parsedDate = typeof dateHeader === 'string' ? Date.parse(dateHeader) : Number.NaN;

            resolve({
              startedEpochMs,
              connectMs: Math.min(connectMs || totalMs, totalMs),
              totalMs,
              statusCode: res.statusCode ?? 0,
              protocol,
              serverTimeMs: Number.isNaN(parsedDate) ? undefined : parsedDate,
            });
          } catch (err) {
            settled = false;
            finishErr(err instanceof Error ? err : new Error(String(err)));
          }
        });
      },
    );

    deadlineTimer = setTimeout(() => {
      const deadlineErr = new Error('request deadline exceeded');
      activeRes?.destroy(deadlineErr);
      req.destroy(deadlineErr);
      finishErr(deadlineErr);
    }, timeoutMs);

    req.on('socket', (socket) => {
      if (isHttps) {
        socket.once('secureConnect', () => {
          connectMs = Math.max(0, performance.now() - startPerf);
        });
      } else {
        socket.once('connect', () => {
          connectMs = Math.max(0, performance.now() - startPerf);
        });
      }
    });

    req.on('timeout', () => {
      req.destroy(new Error('request timed out'));
    });
    req.on('error', (err) => finishErr(err));
    req.end();
  });
}

async function measureMode(
  targetUrl: URL,
  apiKey: string,
  samplesCount: number,
  cold: boolean,
  pauseMs: number,
  timeoutMs: number,
): Promise<{ samples: ProbeSample[]; lastError?: unknown }> {
  const isHttps = targetUrl.protocol === 'https:';
  const makeAgent = (): http.Agent | https.Agent =>
    isHttps
      ? new https.Agent({ keepAlive: !cold, maxSockets: 1 })
      : new http.Agent({ keepAlive: !cold, maxSockets: 1 });

  let agent = makeAgent();
  const samples: ProbeSample[] = [];
  let lastError: unknown;

  try {
    if (!cold) {
      // Warm up the pooled connection once before recording samples.
      try {
        await probeOnce(targetUrl, apiKey, agent, timeoutMs);
      } catch (err) {
        lastError = err;
      }
    }

    for (let i = 0; i < samplesCount; i += 1) {
      if (cold && i > 0) {
        agent.destroy();
        agent = makeAgent();
      }
      try {
        const s = await probeOnce(targetUrl, apiKey, agent, timeoutMs);
        samples.push(s);
      } catch (err) {
        lastError = err;
        if (samples.length === 0 && i === 2) {
          return { samples, lastError };
        }
      }
      if (pauseMs > 0 && i + 1 < samplesCount) {
        await new Promise<void>((resolve) => {
          setTimeout(resolve, pauseMs);
        });
      }
    }
  } finally {
    agent.destroy();
  }

  return { samples, lastError };
}

/**
 * Runs all Argus preflight diagnostic checks and returns a structured report.
 */
export async function runDoctor(options: DoctorOptions = {}): Promise<DoctorReport> {
  const rawBaseUrl =
    typeof options.baseUrl === 'string' && options.baseUrl.trim() !== '' ? options.baseUrl : DEFAULT_BASE_URL;
  const apiKey = typeof options.apiKey === 'string' ? options.apiKey.trim() : '';
  const hmacSecret = typeof options.hmacSecret === 'string' ? options.hmacSecret : '';
  const samplesCount = Math.min(Math.max(Math.trunc(options.samples ?? 20), 3), 100);
  const pauseMs = Math.max(0, options.samplePauseMs ?? DEFAULT_SAMPLE_PAUSE_MS);
  const probeTimeoutMs = Math.max(1, Math.trunc(options.probeTimeoutMs ?? PROBE_TIMEOUT_MS));

  const redactor = createRedactor([apiKey, options.apiKey ?? '', hmacSecret], 300);
  const safeErr = (err: unknown): string => {
    const raw = err instanceof Error ? err.message : String(err ?? 'no error');
    return sanitizeTerminalText(redactor(raw), 300);
  };

  const checks: DoctorCheck[] = [
    checkRuntime(),
    checkHmacVectors(),
    checkHmacSecret(hmacSecret),
  ];

  const setConfigCheck = (status: CheckStatus, message: string): void => {
    const entry: DoctorCheck = { id: 'config', status, message };
    const existingIdx = checks.findIndex((check) => check.id === 'config');
    if (existingIdx >= 0) {
      checks[existingIdx] = entry;
    } else {
      checks.push(entry);
    }
  };

  let normalizedBaseUrl: string | undefined;
  try {
    normalizedBaseUrl = normalizeBaseUrl(rawBaseUrl);
    if (apiKey !== '' && !API_KEY_PATTERN.test(apiKey)) {
      throw new InvalidConfigError('apiKey must consist of visible ASCII characters');
    }
    setConfigCheck('ok', 'The endpoint URL is acceptable.');
  } catch (err) {
    setConfigCheck('fail', safeErr(err));
  }

  let latencyMs: DoctorLatency | undefined;
  let recommendedTimeoutsMs: DoctorRecommendation | undefined;

  if (options.noNetwork) {
    checks.push({
      id: 'network',
      status: 'info',
      message: 'Network checks skipped (--no-network).',
    });
  } else if (normalizedBaseUrl) {
    const probeUrl = new URL(`${normalizedBaseUrl}${PROBE_PATH}`);
    const probeApiKey = API_KEY_PATTERN.test(apiKey) ? apiKey : '';
    const coldResult = await measureMode(probeUrl, probeApiKey, samplesCount, true, pauseMs, probeTimeoutMs);
    let warmSamples: ProbeSample[] = [];
    let lastErr = coldResult.lastError;
    if (coldResult.samples.length > 0) {
      const warmResult = await measureMode(probeUrl, probeApiKey, samplesCount, false, pauseMs, probeTimeoutMs);
      warmSamples = warmResult.samples;
      if (warmResult.lastError !== undefined) {
        lastErr = warmResult.lastError;
      }
    }

    const answered = coldResult.samples.length + warmSamples.length;
    const sent = 2 * samplesCount;

    if (coldResult.samples.length === 0 || warmSamples.length === 0) {
      checks.push({
        id: 'network',
        status: 'fail',
        message: `No usable answer from ${redactUrl(normalizedBaseUrl)}: ${safeErr(lastErr)}`,
      });
    } else {
      const allSamples = [...coldResult.samples, ...warmSamples];
      const hasExpectedStatus = allSamples.some(
        (s) => (s.statusCode >= 200 && s.statusCode < 300) || s.statusCode === 401,
      );
      const lastStatus = allSamples[allSamples.length - 1]!.statusCode;

      if (answered < sent) {
        checks.push({
          id: 'network',
          status: 'warn',
          message: hasExpectedStatus
            ? `${answered} of ${sent} requests were answered; last error: ${safeErr(lastErr)}`
            : `${answered} of ${sent} requests were answered, but none returned 2xx/401 (last HTTP ${lastStatus}); last error: ${safeErr(lastErr)}`,
        });
      } else if (!hasExpectedStatus) {
        checks.push({
          id: 'network',
          status: 'warn',
          message: `${answered} of ${sent} requests were answered over ${warmSamples[0]!.protocol}, but none returned 2xx/401 (last HTTP ${lastStatus}).`,
        });
      } else {
        checks.push({
          id: 'network',
          status: 'ok',
          message: `${answered} of ${sent} requests were answered over ${warmSamples[0]!.protocol}.`,
        });
      }

      const coldConnects = coldResult.samples.map((s) => s.connectMs);
      const coldTotals = coldResult.samples.map((s) => s.totalMs);
      const warmTotals = warmSamples.map((s) => s.totalMs);

      const roundMs = (val: number): number => Math.ceil(val);
      latencyMs = {
        coldConnectP95: roundMs(percentile(coldConnects, 95)),
        coldTotalP95: roundMs(percentile(coldTotals, 95)),
        keepAliveP95: roundMs(percentile(warmTotals, 95)),
      };

      checks.push({
        id: 'cold',
        status: 'info',
        message: `New connection: DNS+TCP+TLS p50 ${roundMs(percentile(coldConnects, 50))} ms, p95 ${latencyMs.coldConnectP95} ms; whole request p50 ${roundMs(percentile(coldTotals, 50))} ms, p95 ${latencyMs.coldTotalP95} ms.`,
      });
      checks.push({
        id: 'keep-alive',
        status: 'info',
        message: `Pooled connection: whole request p50 ${roundMs(percentile(warmTotals, 50))} ms, p95 ${latencyMs.keepAliveP95} ms. This is what most calls of a running service cost.`,
      });

      recommendedTimeoutsMs = recommendTimeouts(latencyMs);

      // API key verification via the SDK's own NetIntel call.
      let sdkClient: ArgusClient | undefined;
      try {
        sdkClient = new ArgusClient(
          {
            baseUrl: normalizedBaseUrl,
            apiKey: apiKey || 'none',
            hmacSecret: 'not-used-by-read-only-calls',
            evalTimeoutMs: probeTimeoutMs,
            netIntelTimeoutMs: probeTimeoutMs,
          },
          { logger: {} },
        );
      } catch (err) {
        setConfigCheck('fail', safeErr(err));
      }

      if (sdkClient) {
        try {
          const intel = await sdkClient.netIntel(PROBE_IP);
          if (apiKey === '') {
            checks.push({
              id: 'api-key',
              status: 'warn',
              message: `No API key was given, yet ${PROBE_PATH} answered 200. Is this an Argus endpoint?`,
            });
          } else {
            const details = intel.network
              ? ` (AS${intel.network.asn} ${sanitizeTerminalText(intel.network.organization ?? '', 80)})`.replace(
                  /\s+\)/,
                  ')',
                )
              : '';
            checks.push({
              id: 'api-key',
              status: 'ok',
              message: `API key accepted; ${PROBE_PATH} answered${details}.`,
            });
          }
        } catch (err) {
          const failure = err instanceof ArgusError ? err : undefined;
          if (failure?.statusCode === 404) {
            checks.push({
              id: 'api-key',
              status: 'fail',
              message: `${PROBE_PATH} answered 404: the base URL does not point at an Argus API.`,
            });
          } else if (
            (failure && failure.statusCode >= 300 && failure.statusCode < 400) ||
            (failure && /redirect/i.test(failure.detail))
          ) {
            checks.push({
              id: 'api-key',
              status: 'fail',
              message:
                'The endpoint answers with a redirect, which the SDK refuses to follow. Use the final URL as base URL.',
            });
          } else if (apiKey === '' && failure?.statusCode === 401) {
            checks.push({
              id: 'api-key',
              status: 'info',
              message:
                'No API key was given (ARGUS_API_KEY): key not checked. The endpoint asks for one, as expected.',
            });
          } else if (failure?.statusCode === 401 || failure?.statusCode === 403) {
            checks.push({
              id: 'api-key',
              status: 'fail',
              message: `API key rejected with HTTP ${failure.statusCode}.`,
            });
          } else if (failure?.statusCode === 429) {
            checks.push({
              id: 'api-key',
              status: 'warn',
              message: 'Rate limited: key not verified. Try again with fewer --samples.',
            });
          } else {
            checks.push({
              id: 'api-key',
              status: 'fail',
              message: `Key not verified: ${safeErr(err)}`,
            });
          }
        } finally {
          await sdkClient.shutdown(1_000);
        }
      }

      // Clock skew check from the fastest pooled sample.
      const fastest = warmSamples.reduce((best, cur) => (cur.totalMs < best.totalMs ? cur : best));
      if (fastest.serverTimeMs === undefined) {
        checks.push({
          id: 'clock',
          status: 'warn',
          message: 'The server sent no Date header: clock skew not checked.',
        });
      } else {
        const skewMs = fastest.startedEpochMs + fastest.totalMs / 2 - (fastest.serverTimeMs + 500);
        const assessed = assessClockSkew(skewMs);
        checks.push({ id: 'clock', status: assessed.status, message: assessed.message });
      }
    }
  }

  const ok = checks.every((check) => check.status !== 'fail');
  return {
    version: VERSION,
    baseUrl: redactUrl(normalizedBaseUrl ?? rawBaseUrl),
    ok,
    checks,
    ...(latencyMs !== undefined ? { latencyMs } : {}),
    ...(recommendedTimeoutsMs !== undefined ? { recommendedTimeoutsMs } : {}),
  };
}

/**
 * Converts a programmatic `DoctorReport` into the canonical cross-SDK CLI JSON schema v2.
 */
export function toDoctorJsonReport(report: DoctorReport): DoctorJsonReport {
  return {
    schema_version: DOCTOR_JSON_SCHEMA_VERSION,
    sdk: DOCTOR_SDK_NAME,
    version: report.version,
    base_url: report.baseUrl,
    ok: report.ok,
    checks: report.checks.map((check) => ({
      id: check.id,
      status: check.status,
      message: check.message,
    })),
    ...(report.latencyMs !== undefined
      ? {
          latency_ms: {
            cold_connect_p95: report.latencyMs.coldConnectP95,
            cold_total_p95: report.latencyMs.coldTotalP95,
            keep_alive_p95: report.latencyMs.keepAliveP95,
          },
        }
      : {}),
    ...(report.recommendedTimeoutsMs !== undefined
      ? {
          recommended_timeouts_ms: {
            connect_timeout: report.recommendedTimeoutsMs.connectTimeoutMs,
            eval_timeout: report.recommendedTimeoutsMs.evalTimeoutMs,
            events_timeout: report.recommendedTimeoutsMs.eventsTimeoutMs,
          },
        }
      : {}),
  };
}

/**
 * Formats a `DoctorReport` as pretty-printed canonical cross-SDK JSON (schema v2).
 */
export function formatDoctorJson(report: DoctorReport): string {
  return `${JSON.stringify(toDoctorJsonReport(report), null, 2)}\n`;
}

/**
 * Formats a `DoctorReport` for human-readable terminal output.
 */
export function formatDoctorReport(report: DoctorReport): string {
  const labels: Record<CheckStatus, string> = {
    ok: '[ OK ]',
    info: '[INFO]',
    warn: '[WARN]',
    fail: '[FAIL]',
  };
  const lines: string[] = [
    `PanoptID Argus doctor (@panoptid/argus ${report.version})`,
    `Endpoint: ${report.baseUrl}`,
    '',
  ];

  let warnings = 0;
  let failures = 0;
  for (const check of report.checks) {
    if (check.status === 'warn') {
      warnings += 1;
    } else if (check.status === 'fail') {
      failures += 1;
    }
    lines.push(`${labels[check.status]} ${check.id.padEnd(12)} ${check.message}`);
  }

  if (report.recommendedTimeoutsMs) {
    const t = report.recommendedTimeoutsMs;
    lines.push(
      '',
      'Recommended timeouts for this host:',
      '',
      '  new ArgusClient({',
      `    evalTimeoutMs: ${t.evalTimeoutMs},`,
      `    eventsTimeoutMs: ${t.eventsTimeoutMs},`,
      '  })',
    );
  }

  lines.push('', `Result: ${report.ok ? 'OK' : 'FAILED'} (${failures} failed, ${warnings} warnings)`);
  return `${lines.join('\n')}\n`;
}

const USAGE_TEXT = `Usage: argus-doctor [options]

Checks runtime, HMAC-SHA256 vectors, configuration, reachability, cold and pooled
latency, API key acceptance, and clock skew, and recommends SDK timeouts.

Options:
  --base-url <url>   Argus endpoint (env ARGUS_BASE_URL, default ${DEFAULT_BASE_URL})
  --api-key <key>    API key (prefer env ARGUS_API_KEY so keys stay off command lines)
  --samples <n>      Measured requests per connection mode, 3 to 100 (default 20)
  --no-network       Skip network reachability, latency, API key, and clock checks
  --json             Print the report as JSON
  --version          Print the version and exit
  --help, -h         Print this help message and exit
`;

export interface CliIO {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly stdout?: (chunk: string) => void;
  readonly stderr?: (chunk: string) => void;
  readonly samplePauseMs?: number;
  readonly probeTimeoutMs?: number;
}

/**
 * Executes the `argus-doctor` CLI and returns the exit code:
 * `0` OK, `1` one or more checks failed, `2` usage error.
 */
export async function runDoctorCli(argv: readonly string[], io: CliIO = {}): Promise<number> {
  const env = io.env ?? process.env;
  const stdout = io.stdout ?? ((s: string) => process.stdout.write(s));
  const stderr = io.stderr ?? ((s: string) => process.stderr.write(s));

  let baseUrl = '';
  let apiKey = '';
  let samples = 20;
  let noNetwork = false;
  let asJson = false;
  let showVersion = false;
  let showHelp = false;

  const sanitizeCliToken = (raw: string): string => {
    const cliRedactor = createRedactor([apiKey, env.ARGUS_API_KEY ?? '', env.ARGUS_HMAC_SECRET ?? ''], 120);
    return sanitizeTerminalText(cliRedactor(raw), 80);
  };

  const takeValue = (flag: string, inlineValue: string | undefined, index: number): { value: string; nextIndex: number } | undefined => {
    if (inlineValue !== undefined) {
      return { value: inlineValue, nextIndex: index };
    }
    const next = argv[index + 1];
    if (next === undefined) {
      stderr(`argus-doctor: option ${flag} requires a value\n`);
      return undefined;
    }
    return { value: next, nextIndex: index + 1 };
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === '--help' || arg === '-h') {
      showHelp = true;
      continue;
    }
    if (arg === '--version') {
      showVersion = true;
      continue;
    }
    if (arg === '--json') {
      asJson = true;
      continue;
    }
    if (arg === '--no-network') {
      noNetwork = true;
      continue;
    }

    const eqIndex = arg.indexOf('=');
    const flag = eqIndex >= 0 ? arg.slice(0, eqIndex) : arg;
    const inlineValue = eqIndex >= 0 ? arg.slice(eqIndex + 1) : undefined;

    if (flag === '--base-url') {
      const taken = takeValue(flag, inlineValue, i);
      if (!taken) {
        return 2;
      }
      baseUrl = taken.value;
      i = taken.nextIndex;
      continue;
    }
    if (flag === '--api-key') {
      const taken = takeValue(flag, inlineValue, i);
      if (!taken) {
        return 2;
      }
      apiKey = taken.value;
      i = taken.nextIndex;
      continue;
    }
    if (flag === '--samples') {
      const taken = takeValue(flag, inlineValue, i);
      if (!taken) {
        return 2;
      }
      if (!/^-?[0-9]+$/.test(taken.value.trim())) {
        stderr(`argus-doctor: invalid value for --samples: ${sanitizeCliToken(taken.value)}\n`);
        return 2;
      }
      samples = Number(taken.value.trim());
      i = taken.nextIndex;
      continue;
    }

    const displayArg = sanitizeCliToken(eqIndex >= 0 ? flag : arg);
    stderr(`argus-doctor: unexpected argument ${JSON.stringify(displayArg)}\n`);
    return 2;
  }

  if (showHelp) {
    stdout(USAGE_TEXT);
    return 0;
  }
  if (showVersion) {
    stdout(`argus-doctor ${VERSION}\n`);
    return 0;
  }

  const report = await runDoctor({
    baseUrl: baseUrl || env.ARGUS_BASE_URL || DEFAULT_BASE_URL,
    apiKey: apiKey || env.ARGUS_API_KEY || '',
    hmacSecret: env.ARGUS_HMAC_SECRET || '',
    samples,
    noNetwork,
    ...(io.samplePauseMs !== undefined ? { samplePauseMs: io.samplePauseMs } : {}),
    ...(io.probeTimeoutMs !== undefined ? { probeTimeoutMs: io.probeTimeoutMs } : {}),
  });

  if (asJson) {
    stdout(formatDoctorJson(report));
  } else {
    stdout(formatDoctorReport(report));
  }

  return report.ok ? 0 : 1;
}
