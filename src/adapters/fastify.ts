import type { ArgusClient } from '../client.js';
import { parseCanonicalIp } from '../ip.js';
import { EventTypes, type Decision, type EvaluateInput, type EventType } from '../types.js';

/**
 * Minimal structural subset of a Fastify `FastifyRequest`.
 * Dependency-free and directly assignable from real Fastify types.
 */
export interface FastifyRequestLike {
  readonly ip?: string;
  readonly headers: Readonly<Record<string, string | string[] | undefined>>;
  readonly socket?: { readonly remoteAddress?: string };
  argusDecision?: Decision;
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
   * Optional trusted reverse-proxy header name (lowercase, e.g. `'cf-connecting-ip'` or `'x-real-ip'`).
   * Only use headers written and sanitized by your own proxy.
   */
  readonly trustedHeader?: string;
}

/**
 * Extracts a canonical IPv4/IPv6 client address from a Fastify request.
 */
export function extractFastifyClientIp(request: FastifyRequestLike, opts?: ExtractFastifyIpOptions): string {
  if (opts?.trustedHeader) {
    const rawHeader = request.headers[opts.trustedHeader.toLowerCase()];
    const first = Array.isArray(rawHeader) ? rawHeader[0] : rawHeader;
    if (typeof first === 'string') {
      const candidate = first.split(',')[0]?.trim() ?? '';
      const canonical = parseCanonicalIp(candidate);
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

  return async (request: TReq, reply: TReply): Promise<void> => {
    try {
      const input = await options.extractInput(request);
      const decision = await client.evaluate(eventType, input);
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
    } catch {
      // Fail open: an unexpected error in input extraction never blocks user traffic.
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
