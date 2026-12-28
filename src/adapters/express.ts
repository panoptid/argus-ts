import type { ArgusClient } from '../client.js';
import { redactErrorCause } from '../errors.js';
import { parseCanonicalIp } from '../ip.js';
import { createRedactor, SafeLogger, type ArgusLogger, type LogLevel, type Redactor } from '../redact.js';
import { EventTypes, type Decision, type EvaluateInput, type EventType, type OutcomeInput } from '../types.js';

const ARGUS_CLIENT_LOG_SYMBOL = Symbol.for('PANOPTID_ARGUS_CLIENT_LOG');
const ARGUS_CLIENT_REDACT_SYMBOL = Symbol.for('PANOPTID_ARGUS_CLIENT_REDACT');
const FALLBACK_REDACTOR: Redactor = createRedactor();

function getClientRedactor(client: ArgusClient): Redactor {
  const candidate = (client as unknown as Record<PropertyKey, unknown> | null)?.[ARGUS_CLIENT_REDACT_SYMBOL];
  return typeof candidate === 'function' ? (candidate as Redactor) : FALLBACK_REDACTOR;
}

function logAdapterWarn(
  client: ArgusClient,
  logger: ArgusLogger | undefined,
  redactor: Redactor,
  message: string,
  context: Record<string, unknown>,
): void {
  try {
    if (logger) {
      new SafeLogger(logger, redactor).log('warn', message, context);
      return;
    }
    const clientLog = (client as unknown as Record<PropertyKey, unknown> | null)?.[ARGUS_CLIENT_LOG_SYMBOL];
    if (typeof clientLog === 'function') {
      (clientLog as (level: LogLevel, msg: string, ctx?: Record<string, unknown>) => void)('warn', message, context);
    }
  } catch {
    // Logging errors must never interfere with request handling.
  }
}

/**
 * Minimal structural subset of an Express `Request`.
 * Keeps the adapter completely dependency-free while remaining assignable from `express.Request`.
 */
export interface ExpressRequestLike {
  readonly ip?: string | undefined;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly socket?: { readonly remoteAddress?: string | undefined } | undefined;
  readonly body?: unknown;
}

/**
 * Minimal structural subset of an Express `Response`.
 */
export interface ExpressResponseLike {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  locals: Record<string, any>;
  status(code: number): this;
  json(body: unknown): unknown;
  once?(event: 'finish', listener: () => void): unknown;
}

export type ExpressNextFunction = (err?: unknown) => void;

export type ExpressMiddleware<
  TReq extends ExpressRequestLike = ExpressRequestLike,
  TRes extends ExpressResponseLike = ExpressResponseLike,
> = (req: TReq, res: TRes, next: ExpressNextFunction) => void;

export interface ExtractExpressIpOptions {
  /**
   * Optional single-value header overwritten by your reverse proxy (lowercase, e.g.
   * `'cf-connecting-ip'`, `'fly-client-ip'`, or a single-value `'x-real-ip'`).
   *
   * Multi-value or comma-separated headers (such as `X-Forwarded-For`) are rejected so a
   * client-spoofed left-most entry is never trusted; configure Express
   * `app.set('trust proxy', ...)` and rely on `req.ip` for multi-hop `X-Forwarded-For`.
   */
  readonly trustedHeader?: string;
}

/**
 * Extracts a canonical IPv4/IPv6 client address from an Express request.
 * Prefers a single-value `trustedHeader` when configured, then `req.ip`, then
 * `req.socket.remoteAddress`.
 */
export function extractExpressClientIp(req: ExpressRequestLike, opts?: ExtractExpressIpOptions): string {
  if (opts?.trustedHeader) {
    const rawHeader = req.headers[opts.trustedHeader.toLowerCase()];
    const single = Array.isArray(rawHeader) ? (rawHeader.length === 1 ? rawHeader[0] : undefined) : rawHeader;
    if (typeof single === 'string' && !single.includes(',')) {
      const canonical = parseCanonicalIp(single);
      if (canonical) {
        return canonical;
      }
    }
  }
  if (typeof req.ip === 'string') {
    const canonical = parseCanonicalIp(req.ip);
    if (canonical) {
      return canonical;
    }
  }
  if (typeof req.socket?.remoteAddress === 'string') {
    const canonical = parseCanonicalIp(req.socket.remoteAddress);
    if (canonical) {
      return canonical;
    }
  }
  return '';
}

export interface ExpressArgusMiddlewareOptions<
  TReq extends ExpressRequestLike = ExpressRequestLike,
  TRes extends ExpressResponseLike = ExpressResponseLike,
> {
  /** Event type to evaluate. Default: `'otp.send'`. */
  readonly eventType?: EventType;
  /** Extracts evaluation input from the incoming request. */
  readonly extractInput: (req: TReq) => EvaluateInput | Promise<EvaluateInput>;
  /** Key in `res.locals` where the `Decision` is stored. Default: `'argusDecision'`. */
  readonly localsKey?: string;
  /** Optional logger for redacted warnings when `extractInput` or handlers fail. Falls back to the client's logger. */
  readonly logger?: ArgusLogger;
  /** Optional hook invoked with a redacted error when `extractInput` throws (middleware still fails open). */
  readonly onExtractError?: (error: Error, req: TReq) => Promise<void> | void;
  /** Custom handler when `decision.isBlocked()`. Default: HTTP 429 JSON `{ error: 'Too many requests' }`. */
  readonly onBlock?: (req: TReq, res: TRes, decision: Decision) => Promise<void> | void;
  /** Optional handler when `decision.isChallenged()`. When omitted, calls `next()` with decision in `res.locals`. */
  readonly onChallenge?: (req: TReq, res: TRes, next: ExpressNextFunction, decision: Decision) => Promise<void> | void;
}

/**
 * Creates a fail-open Express middleware that evaluates incoming requests against Argus.
 */
export function createArgusMiddleware<
  TReq extends ExpressRequestLike = ExpressRequestLike,
  TRes extends ExpressResponseLike = ExpressResponseLike,
>(client: ArgusClient, options: ExpressArgusMiddlewareOptions<TReq, TRes>): ExpressMiddleware<TReq, TRes> {
  const eventType = options.eventType ?? EventTypes.OtpSend;
  const localsKey = options.localsKey ?? 'argusDecision';
  const redactor = getClientRedactor(client);

  return (req: TReq, res: TRes, next: ExpressNextFunction): void => {
    let nextCalled = false;
    const safeNext: ExpressNextFunction = (...args: [err?: unknown]): void => {
      if (nextCalled) {
        return;
      }
      nextCalled = true;
      try {
        if (args.length > 0) {
          next(args[0]);
        } else {
          next();
        }
      } catch (nextErr) {
        const safeErr = redactErrorCause(nextErr, redactor) ?? new Error('next() threw');
        logAdapterWarn(client, options.logger, redactor, 'argus: Express next() threw synchronously', {
          adapter: 'express',
          type: safeErr.name,
          error: safeErr.message,
        });
      }
    };

    void (async () => {
      let decision: Decision;
      try {
        const input = await options.extractInput(req);
        decision = await client.evaluate(eventType, input);
      } catch (err) {
        // Fail open: an unexpected error in input extraction never blocks user traffic.
        const safeErr = redactErrorCause(err, redactor) ?? new Error('extractInput failed');
        logAdapterWarn(client, options.logger, redactor, 'argus: extractInput threw an error, failing open', {
          adapter: 'express',
          type: safeErr.name,
          error: safeErr.message,
        });
        if (options.onExtractError) {
          try {
            const hookResult = options.onExtractError(safeErr, req);
            if (hookResult && typeof (hookResult as PromiseLike<unknown>).then === 'function') {
              Promise.resolve(hookResult).catch(() => {});
            }
          } catch {
            // Never let onExtractError break fail-open handling.
          }
        }
        safeNext();
        return;
      }

      try {
        res.locals[localsKey] = decision;

        if (decision.isBlocked()) {
          if (options.onBlock) {
            await options.onBlock(req, res, decision);
          } else {
            res.status(429).json({ error: 'Too many requests' });
          }
          return;
        }
        if (decision.isChallenged() && options.onChallenge) {
          await options.onChallenge(req, res, safeNext, decision);
          return;
        }
      } catch (err) {
        if (nextCalled) {
          const safeErr = redactErrorCause(err, redactor) ?? new Error('Argus decision handler failed');
          logAdapterWarn(
            client,
            options.logger,
            redactor,
            'argus: Express decision handler threw after next() was already called',
            {
              adapter: 'express',
              type: safeErr.name,
              error: safeErr.message,
            },
          );
          return;
        }
        // Never fail open once a verdict has been received; pass to Express error handling.
        safeNext(err || new Error('Argus decision handler failed'));
        return;
      }

      safeNext();
    })();
  };
}

/**
 * Queues an asynchronous outcome report once the Express response finishes.
 */
export function recordOutcomeOnFinish(
  client: ArgusClient,
  res: ExpressResponseLike,
  getOutcome: () => OutcomeInput | undefined,
): void {
  const redactor = getClientRedactor(client);
  const submit = (): void => {
    try {
      const outcome = getOutcome();
      if (outcome) {
        client.recordOutcomeAsync(outcome);
      }
    } catch (err) {
      const safeErr = redactErrorCause(err, redactor) ?? new Error('getOutcome failed');
      logAdapterWarn(client, undefined, redactor, 'argus: getOutcome threw an error, outcome skipped', {
        adapter: 'express',
        type: safeErr.name,
        error: safeErr.message,
      });
    }
  };

  if (typeof res.once !== 'function') {
    submit();
    return;
  }
  res.once('finish', submit);
}
