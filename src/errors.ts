import { createRedactor, type Redactor } from './redact.js';

/**
 * Stable, machine-readable cause suitable as a metric label.
 * An HTTP status without a dedicated constant is reported as `"http_<status>"`,
 * for example `"http_503"`.
 */
export type Reason =
  | 'disabled'
  | 'invalid_ip'
  | 'invalid_event_type'
  | 'missing_decision_id'
  | 'invalid_decision_id'
  | 'breaker_open'
  | 'canceled'
  | 'transport_error'
  | 'rate_limited'
  | 'invalid_response'
  | 'internal_error'
  | `http_${number}`;

export const Reasons = {
  Disabled: 'disabled',
  InvalidIp: 'invalid_ip',
  InvalidEventType: 'invalid_event_type',
  MissingDecisionId: 'missing_decision_id',
  InvalidDecisionId: 'invalid_decision_id',
  BreakerOpen: 'breaker_open',
  Canceled: 'canceled',
  TransportError: 'transport_error',
  RateLimited: 'rate_limited',
  InvalidResponse: 'invalid_response',
  InternalError: 'internal_error',
} as const satisfies Record<string, Reason>;

export type ArgusErrorCode =
  | 'INVALID_CONFIG'
  | 'DISABLED'
  | 'BREAKER_OPEN'
  | 'INVALID_IP'
  | 'INVALID_EVENT_TYPE'
  | 'INVALID_DECISION_ID'
  | 'INVALID_RESPONSE'
  | 'NOT_FOUND'
  | 'TRANSPORT_ERROR'
  | 'RATE_LIMITED'
  | 'CANCELED'
  | 'HTTP_ERROR'
  | 'INTERNAL_ERROR';

export type Operation = 'config' | 'evaluate' | 'events' | 'netintel' | 'lookup';

/**
 * Single validation failure inside an RFC 9457 Problem document.
 */
export interface FieldError {
  readonly field: string;
  readonly code: string;
  readonly message: string;
}

/**
 * RFC 9457 error document returned by Argus.
 */
export interface Problem {
  readonly type: string;
  readonly title: string;
  readonly status: number;
  readonly detail?: string;
  readonly instance?: string;
  readonly errors?: readonly FieldError[];
}

export function problemHas(problem: Problem | undefined, field: string, code: string): boolean {
  if (!problem?.errors) {
    return false;
  }
  return problem.errors.some((entry) => entry.field === field && entry.code === code);
}

/**
 * Summarizes a Problem document by its title and up to 5 "field:code" pairs.
 * Free-text detail is omitted because it may quote request data.
 */
export function describeProblem(problem: Problem): string {
  const parts: string[] = [];
  if (problem.title) {
    parts.push(problem.title);
  }
  if (problem.errors && problem.errors.length > 0) {
    const fields = problem.errors.slice(0, 5).map((entry) => `${entry.field}:${entry.code}`);
    parts.push(`[${fields.join(', ')}]`);
  }
  return parts.join(' ');
}

export function parseProblem(raw: unknown): Problem | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.title !== 'string' || obj.title === '') {
    return undefined;
  }
  const errors: FieldError[] = [];
  if (Array.isArray(obj.errors)) {
    for (const item of obj.errors) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const record = item as Record<string, unknown>;
        if (typeof record.field === 'string' && typeof record.code === 'string') {
          errors.push({
            field: record.field,
            code: record.code,
            message: typeof record.message === 'string' ? record.message : '',
          });
        }
      }
    }
  }
  return {
    type: typeof obj.type === 'string' ? obj.type : '',
    title: obj.title,
    status: typeof obj.status === 'number' && Number.isFinite(obj.status) ? obj.status : 0,
    ...(typeof obj.detail === 'string' && obj.detail !== '' ? { detail: obj.detail } : {}),
    ...(typeof obj.instance === 'string' && obj.instance !== '' ? { instance: obj.instance } : {}),
    ...(errors.length > 0 ? { errors } : {}),
  };
}

const MAX_CAUSE_DEPTH = 5;
const DEFAULT_ERROR_REDACTOR: Redactor = createRedactor();
const REDACTED_CAUSE_BRAND = Symbol('argus.redactedCause');
const SAFE_ERROR_CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/;

export function markRedactedCause<T extends Error>(err: T): T {
  Object.defineProperty(err, REDACTED_CAUSE_BRAND, {
    value: true,
    enumerable: false,
    configurable: false,
    writable: false,
  });
  return err;
}

function isRedactedCause(value: unknown): value is Error {
  try {
    return (
      value instanceof Error &&
      (value as unknown as Record<PropertyKey, unknown>)[REDACTED_CAUSE_BRAND] === true
    );
  } catch {
    return false;
  }
}

function extractSafeErrorCode(cause: object, redact: Redactor): string | undefined {
  try {
    const raw = (cause as { code?: unknown }).code;
    if (typeof raw === 'string' && SAFE_ERROR_CODE_PATTERN.test(raw) && redact(raw) === raw) {
      return raw;
    }
  } catch {
    // Ignore throwing `code` getters.
  }
  return undefined;
}

/**
 * Rebuilds a stack from the already-redacted header and the frame lines only, so a
 * multi-line message (or secret) can never survive line-by-line redaction.
 */
export function redactStack(name: string, message: string, stack: string, redact: Redactor): string {
  const frames = stack.split(/\r?\n/).filter((line) => /^\s+at\s/.test(line));
  return [`${name}: ${message}`, ...frames.map((line) => redact(line))].join('\n');
}

/**
 * Returns a copy of an RFC 9457 Problem document with all string fields passed through `redact`.
 */
export function redactProblem(problem: Problem, redact: Redactor = DEFAULT_ERROR_REDACTOR): Problem {
  const errors = problem.errors?.map((entry) => ({
    field: redact(entry.field),
    code: redact(entry.code),
    message: redact(entry.message),
  }));
  return {
    type: redact(problem.type),
    title: redact(problem.title),
    status: problem.status,
    ...(problem.detail !== undefined ? { detail: redact(problem.detail) } : {}),
    ...(problem.instance !== undefined ? { instance: redact(problem.instance) } : {}),
    ...(errors !== undefined ? { errors } : {}),
  };
}

function redactCauseInner(
  cause: unknown,
  redact: Redactor,
  seen: WeakSet<object>,
  depth: number,
): Error | undefined {
  try {
    if (cause === undefined || cause === null) {
      return undefined;
    }
    if (depth >= MAX_CAUSE_DEPTH) {
      const truncated = new Error('[cause chain truncated]');
      truncated.stack = `${truncated.name}: ${truncated.message}`;
      return markRedactedCause(truncated);
    }
    if (cause instanceof Error) {
      if (seen.has(cause)) {
        const circular = new Error('[circular cause]');
        circular.stack = `${circular.name}: ${circular.message}`;
        return markRedactedCause(circular);
      }
      seen.add(cause);

      const safeName = redact(cause.name || 'Error');
      const safeMessage = redact(cause.message ?? '');
      const aggErrors = (cause as { errors?: unknown }).errors;
      const rawNested =
        'cause' in cause && cause.cause !== undefined
          ? cause.cause
          : Array.isArray(aggErrors) && aggErrors.length > 0
            ? aggErrors[0]
            : undefined;
      const safeNested =
        rawNested !== undefined ? redactCauseInner(rawNested, redact, seen, depth + 1) : undefined;

      const safeErr = new Error(safeMessage, safeNested !== undefined ? { cause: safeNested } : undefined);
      safeErr.name = safeName;
      const safeCode = extractSafeErrorCode(cause, redact);
      if (safeCode !== undefined) {
        (safeErr as Error & { code?: string }).code = safeCode;
      }
      if (typeof cause.stack === 'string') {
        safeErr.stack = redactStack(safeName, safeMessage, cause.stack, redact);
      }
      return markRedactedCause(safeErr);
    }
    if (typeof cause === 'object') {
      if (seen.has(cause)) {
        const circular = new Error('[circular cause]');
        circular.stack = `${circular.name}: ${circular.message}`;
        return markRedactedCause(circular);
      }
      seen.add(cause);
      let text: string;
      try {
        const rawMsg = (cause as { message?: unknown }).message;
        text = typeof rawMsg === 'string' ? rawMsg : String(cause);
      } catch {
        text = '[unserializable cause]';
      }
      const safeErr = new Error(redact(text));
      const safeCode = extractSafeErrorCode(cause, redact);
      if (safeCode !== undefined) {
        (safeErr as Error & { code?: string }).code = safeCode;
      }
      safeErr.stack = `${safeErr.name}: ${safeErr.message}`;
      return markRedactedCause(safeErr);
    }
    const safeErr = new Error(redact(String(cause)));
    safeErr.stack = `${safeErr.name}: ${safeErr.message}`;
    return markRedactedCause(safeErr);
  } catch {
    // Hostile getters or proxies must never turn error handling itself into a failure.
    const opaque = new Error('[unserializable cause]');
    opaque.stack = `${opaque.name}: ${opaque.message}`;
    return markRedactedCause(opaque);
  }
}

/**
 * Wraps and redacts an arbitrary thrown cause (and its nested `cause` chain) so secrets,
 * tokens, phone-like digit runs, and arbitrary enumerable properties never leak into logs.
 * Standard uppercase system error `code` values (such as `ECONNREFUSED`) are preserved
 * when safe.
 */
export function redactErrorCause(cause: unknown, redact: Redactor = DEFAULT_ERROR_REDACTOR): Error | undefined {
  return redactCauseInner(cause, redact, new WeakSet<object>(), 0);
}

function serializeRedactedCause(
  cause: unknown,
  redact: Redactor,
  seen: WeakSet<object>,
  depth: number,
): Record<string, unknown> | undefined {
  try {
    if (cause === undefined || cause === null) {
      return undefined;
    }
    if (depth >= MAX_CAUSE_DEPTH) {
      return { name: 'Error', message: '[cause chain truncated]' };
    }
    if (cause instanceof Error) {
      if (seen.has(cause)) {
        return { name: 'Error', message: '[circular cause]' };
      }
      seen.add(cause);
      const nested =
        'cause' in cause && cause.cause !== undefined
          ? serializeRedactedCause(cause.cause, redact, seen, depth + 1)
          : undefined;
      const safeCode = extractSafeErrorCode(cause, redact);
      return {
        name: redact(cause.name || 'Error'),
        message: redact(cause.message ?? ''),
        ...(safeCode !== undefined ? { code: safeCode } : {}),
        ...(nested !== undefined ? { cause: nested } : {}),
      };
    }
    if (typeof cause === 'object') {
      if (seen.has(cause)) {
        return { name: 'Error', message: '[circular cause]' };
      }
      seen.add(cause);
    }
    return { name: 'Error', message: redact(String(cause)) };
  } catch {
    return { name: 'Error', message: '[unserializable cause]' };
  }
}

export interface ArgusErrorInit {
  readonly op: Operation;
  readonly reason: Reason;
  readonly code: ArgusErrorCode;
  readonly statusCode?: number;
  readonly problem?: Problem;
  readonly detail?: string;
  readonly cause?: unknown;
}

/**
 * Describes why a call to Argus produced no usable answer.
 * Its message, problem fields, and cause chain are redacted so they never leak
 * secrets, raw identifiers, or raw HTTP response bodies into loggers or serializers.
 */
export class ArgusError extends Error {
  readonly op: Operation;
  readonly reason: Reason;
  readonly code: ArgusErrorCode;
  readonly statusCode: number;
  readonly problem?: Problem;
  readonly detail: string;
  readonly #redact: Redactor;

  constructor(init: ArgusErrorInit, redact?: Redactor) {
    const effectiveRedact = redact ?? DEFAULT_ERROR_REDACTOR;
    const detail = init.detail !== undefined ? effectiveRedact(init.detail) : '';
    const message = detail ? `argus: ${init.op}: ${init.reason}: ${detail}` : `argus: ${init.op}: ${init.reason}`;
    const safeCause =
      init.cause !== undefined
        ? isRedactedCause(init.cause)
          ? init.cause
          : redactErrorCause(init.cause, effectiveRedact)
        : undefined;
    super(message, safeCause !== undefined ? { cause: safeCause } : undefined);
    this.name = 'ArgusError';
    this.op = init.op;
    this.reason = init.reason;
    this.code = init.code;
    this.statusCode = init.statusCode ?? 0;
    this.detail = detail;
    this.#redact = effectiveRedact;
    if (init.problem !== undefined) {
      this.problem = redactProblem(init.problem, effectiveRedact);
    }
  }

  toJSON(): Record<string, unknown> {
    const serializedCause =
      this.cause !== undefined ? serializeRedactedCause(this.cause, this.#redact, new WeakSet<object>(), 0) : undefined;
    return {
      name: this.name,
      message: this.#redact(this.message),
      op: this.op,
      reason: this.reason,
      code: this.code,
      statusCode: this.statusCode,
      detail: this.#redact(this.detail),
      ...(this.problem !== undefined ? { problem: redactProblem(this.problem, this.#redact) } : {}),
      ...(serializedCause !== undefined ? { cause: serializedCause } : {}),
    };
  }

  [Symbol.for('nodejs.util.inspect.custom')](): Record<string, unknown> {
    return this.toJSON();
  }
}

/**
 * Thrown synchronously by `new ArgusClient(...)` or `new EntityHasher(...)` when
 * configuration is invalid. Never quotes secrets or credentials.
 */
export class InvalidConfigError extends ArgusError {
  constructor(detail: string) {
    super({
      op: 'config',
      reason: Reasons.InternalError,
      code: 'INVALID_CONFIG',
      detail,
    });
    this.name = 'InvalidConfigError';
    this.message = `argus: invalid configuration: ${this.detail}`;
  }
}
