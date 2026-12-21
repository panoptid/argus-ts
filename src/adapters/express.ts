import type { ArgusClient } from '../client.js';
import { parseCanonicalIp } from '../ip.js';
import { EventTypes, type Decision, type EvaluateInput, type EventType, type OutcomeInput } from '../types.js';

/**
 * Minimal structural subset of an Express `Request`.
 * Keeps the adapter completely dependency-free while remaining assignable from `express.Request`.
 */
export interface ExpressRequestLike {
  readonly ip?: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly socket?: { readonly remoteAddress?: string };
}

/**
 * Minimal structural subset of an Express `Response`.
 */
export interface ExpressResponseLike {
  locals: Record<string, unknown>;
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
   * Optional trusted reverse-proxy header name (lowercase, e.g. `'cf-connecting-ip'` or `'x-real-ip'`).
   * Only configure a header that your own reverse proxy sets and strips from untrusted clients.
   */
  readonly trustedHeader?: string;
}

/**
 * Extracts a canonical IPv4/IPv6 client address from an Express request.
 * Prefers `trustedHeader` when configured, then `req.ip`, then `req.socket.remoteAddress`.
 */
export function extractExpressClientIp(req: ExpressRequestLike, opts?: ExtractExpressIpOptions): string {
  if (opts?.trustedHeader) {
    const rawHeader = req.headers[opts.trustedHeader.toLowerCase()];
    const first = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    if (typeof first === 'string') {
      const candidate = first.split(',')[0]?.trim() ?? '';
      const canonical = parseCanonicalIp(candidate);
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
  readonly onBlock?: (req: TReq, res: TRes, decision: Decision) => void;
  /** Optional handler when `decision.isChallenged()`. When omitted, calls `next()` with decision in `res.locals`. */
  readonly onChallenge?: (req: TReq, res: TRes, next: ExpressNextFunction, decision: Decision) => void;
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
      try {
        const input = await options.extractInput(req);
        const decision = await client.evaluate(eventType, input);
        res.locals[localsKey] = decision;

        if (decision.isBlocked()) {
          if (options.onBlock) {
            options.onBlock(req, res, decision);
          } else {
            res.status(429).json({ error: 'Too many requests' });
          }
          return;
        }
        if (decision.isChallenged() && options.onChallenge) {
          options.onChallenge(req, res, next, decision);
          return;
        }
        next();
      } catch {
        // Fail open: an unexpected error in input extraction never blocks user traffic.
        next();
      }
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
