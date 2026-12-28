import type { ArgusClient } from '../client.js';
import {
  createRedactor,
  RateLimiter,
  SafeLogger,
  type ArgusLogger,
  type LogLevel,
  type Redactor,
} from '../redact.js';

const ARGUS_CLIENT_LOG_SYMBOL = Symbol.for('PANOPTID_ARGUS_CLIENT_LOG');
const ARGUS_CLIENT_REDACT_SYMBOL = Symbol.for('PANOPTID_ARGUS_CLIENT_REDACT');
const FALLBACK_REDACTOR: Redactor = createRedactor();

export function getClientRedactor(client: ArgusClient): Redactor {
  const candidate = (client as unknown as Record<PropertyKey, unknown> | null)?.[ARGUS_CLIENT_REDACT_SYMBOL];
  return typeof candidate === 'function' ? (candidate as Redactor) : FALLBACK_REDACTOR;
}

/**
 * Emits a rate-limited, redacted `error`-level record so adapter integration failures
 * (such as throwing `extractInput`, `next()`, or `getOutcome()`) are visible even with
 * the default `ArgusClient` logger while preventing log flooding from malformed traffic.
 */
export function logAdapterError(
  client: ArgusClient,
  logger: ArgusLogger | undefined,
  redactor: Redactor,
  rateLimiter: RateLimiter,
  message: string,
  context: Record<string, unknown>,
): void {
  try {
    const rate = rateLimiter.allow(Date.now());
    if (!rate.allowed) {
      return;
    }
    const ctxWithSuppressed = { ...context, suppressed: rate.suppressed };
    if (logger) {
      new SafeLogger(logger, redactor).log('error', message, ctxWithSuppressed);
      return;
    }
    const clientLog = (client as unknown as Record<PropertyKey, unknown> | null)?.[ARGUS_CLIENT_LOG_SYMBOL];
    if (typeof clientLog === 'function') {
      (clientLog as (level: LogLevel, msg: string, ctx?: Record<string, unknown>) => void)(
        'error',
        message,
        ctxWithSuppressed,
      );
      return;
    }
    new SafeLogger(undefined, redactor).log('error', message, ctxWithSuppressed);
  } catch {
    // Logging errors must never interfere with request handling.
  }
}
