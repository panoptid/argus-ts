import type { ArgusClient } from '../client.js';
import { redactErrorCause } from '../errors.js';
import { parseCanonicalIp } from '../ip.js';
import { createRedactor, SafeLogger, type ArgusLogger, type LogLevel, type Redactor } from '../redact.js';
import { EventTypes, type Decision, type EvaluateInput, type EventType } from '../types.js';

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
 * Minimal structural subset of a Fastify `FastifyRequest`.
 * Dependency-free and directly assignable from real Fastify types.
 */
export interface FastifyRequestLike {
  readonly ip?: string | undefined;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly socket?: { readonly remoteAddress?: string | undefined } | undefined;
  readonly body?: unknown;
  argusDecision?: Decision | undefined;
}

/**
 * Minimal structural subset of a Fastify `FastifyReply`.
 */
export interface FastifyReplyLike {
  code(statusCode: number): this;
  send(payload?: unknown): unknown;
}

/**
 * Minimal structural subset of a Fastify `FastifyInstance`.
 */
export interface FastifyInstanceLike {
  addHook(name: 'onClose', hook: () => Promise<void> | void): unknown;
}

export type FastifyPreHandler<
  TReq extends FastifyRequestLike = FastifyRequestLike,
  TReply extends FastifyReplyLike = FastifyReplyLike,
> = (request: TReq, reply: TReply) => Promise<void>;

export interface ExtractFastifyIpOptions {
  /**
   * Optional single-value header overwritten by your reverse proxy (lowercase, e.g.
   * `'cf-connecting-ip'`, `'fly-client-ip'`, or a single-value `'x-real-ip'`).
   *
   * Multi-value or comma-separated headers (such as `X-Forwarded-For`) are rejected so a
   * client-spoofed left-most entry is never trusted; configure Fastify `trustProxy` and
   * rely on `request.ip` for multi-hop `X-Forwarded-For`.
   */
  readonly trustedHeader?: string;
}

/**
 * Extracts a canonical IPv4/IPv6 client address from a Fastify request.
 * Prefers a single-value `trustedHeader` when configured, then `request.ip`, then
 * `request.socket.remoteAddress`.
 */
export function extractFastifyClientIp(request: FastifyRequestLike, opts?: ExtractFastifyIpOptions): string {
  if (opts?.trustedHeader) {
    const rawHeader = request.headers[opts.trustedHeader.toLowerCase()];
    const single = Array.isArray(rawHeader) ? (rawHeader.length === 1 ? rawHeader[0] : undefined) : rawHeader;
    if (typeof single === 'string' && !single.includes(',')) {
      const canonical = parseCanonicalIp(single);
      if (canonical) {
        return canonical;
      }
    }
  }
  if (typeof request.ip === 'string') {
    const canonical = parseCanonicalIp(request.ip);
    if (canonical) {
      return canonical;
    }
  }
  if (typeof request.socket?.remoteAddress === 'string') {
    const canonical = parseCanonicalIp(request.socket.remoteAddress);
    if (canonical) {
      return canonical;
    }
  }
  return '';
}

export interface FastifyArgusPreHandlerOptions<
  TReq extends FastifyRequestLike = FastifyRequestLike,
  TReply extends FastifyReplyLike = FastifyReplyLike,
> {
  /** Event type to evaluate. Default: `'otp.send'`. */
  readonly eventType?: EventType;
  /** Extracts evaluation input from the incoming request. */
  readonly extractInput: (request: TReq) => EvaluateInput | Promise<EvaluateInput>;
  /** Optional logger for redacted warnings when `extractInput` throws. Falls back to the client's logger. */
  readonly logger?: ArgusLogger;
  /** Optional hook invoked with a redacted error when `extractInput` throws (hook still fails open). */
  readonly onExtractError?: (error: Error, request: TReq) => Promise<void> | void;
  /** Custom handler when `decision.isBlocked()`. Default: HTTP 429 `{ error: 'Too many requests' }`. */
  readonly onBlock?: (request: TReq, reply: TReply, decision: Decision) => Promise<void> | void;
  /** Optional handler when `decision.isChallenged()`. */
  readonly onChallenge?: (request: TReq, reply: TReply, decision: Decision) => Promise<void> | void;
}

/**
 * Creates a fail-open Fastify `preHandler` hook that evaluates incoming requests against Argus
 * and attaches the `Decision` to `request.argusDecision`.
 */
export function createArgusPreHandler<
  TReq extends FastifyRequestLike = FastifyRequestLike,
  TReply extends FastifyReplyLike = FastifyReplyLike,
>(client: ArgusClient, options: FastifyArgusPreHandlerOptions<TReq, TReply>): FastifyPreHandler<TReq, TReply> {
  const eventType = options.eventType ?? EventTypes.OtpSend;
  const redactor = getClientRedactor(client);

  return async (request: TReq, reply: TReply): Promise<void> => {
    let decision: Decision;
    try {
      const input = await options.extractInput(request);
      decision = await client.evaluate(eventType, input);
    } catch (err) {
      // Fail open: an unexpected error in input extraction never blocks user traffic.
      const safeErr = redactErrorCause(err, redactor) ?? new Error('extractInput failed');
      logAdapterWarn(client, options.logger, redactor, 'argus: extractInput threw an error, failing open', {
        adapter: 'fastify',
        type: safeErr.name,
        error: safeErr.message,
      });
      if (options.onExtractError) {
        try {
          const hookResult = options.onExtractError(safeErr, request);
          if (hookResult && typeof (hookResult as PromiseLike<unknown>).then === 'function') {
            Promise.resolve(hookResult).catch(() => {});
          }
        } catch {
          // Never let onExtractError break fail-open handling.
        }
      }
      return;
    }

    request.argusDecision = decision;

    if (decision.isBlocked()) {
      if (options.onBlock) {
        await options.onBlock(request, reply, decision);
      } else {
        await reply.code(429).send({ error: 'Too many requests' });
      }
      return;
    }
    if (decision.isChallenged() && options.onChallenge) {
      await options.onChallenge(request, reply, decision);
    }
  };
}

/**
 * Registers a Fastify `onClose` hook that gracefully drains pending async outcomes via `client.shutdown()`.
 */
export function registerArgusShutdownHook(
  fastify: FastifyInstanceLike,
  client: ArgusClient,
  timeoutMs = 5_000,
): void {
  fastify.addHook('onClose', async () => {
    await client.shutdown(timeoutMs);
  });
}
