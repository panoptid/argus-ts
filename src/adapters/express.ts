import type { ArgusClient } from '../client.js';
import { parseCanonicalIp } from '../ip.js';
import { EventTypes, type Decision, type EvaluateInput, type EventType, type OutcomeInput } from '../types.js';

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

  return (req: TReq, res: TRes, next: ExpressNextFunction): void => {
    void (async () => {
      let decision: Decision;
      try {
        const input = await options.extractInput(req);
        decision = await client.evaluate(eventType, input);
      } catch {
        // Fail open: an unexpected error in input extraction never blocks user traffic.
        next();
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
          await options.onChallenge(req, res, next, decision);
          return;
        }
      } catch (err) {
        // Never fail open once a verdict has been received; pass to Express error handling.
        next(err || new Error('Argus decision handler failed'));
        return;
      }

      next();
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
  if (typeof res.once !== 'function') {
    const outcome = getOutcome();
    if (outcome) {
      client.recordOutcomeAsync(outcome);
    }
    return;
  }
  res.once('finish', () => {
    try {
      const outcome = getOutcome();
      if (outcome) {
        client.recordOutcomeAsync(outcome);
      }
    } catch {
      // Never throw inside response finish listeners.
    }
  });
}
