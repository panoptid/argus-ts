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
 * Its message is always safe to log: it contains no secrets, raw identifiers,
 * or raw HTTP response bodies.
 */
export class ArgusError extends Error {
  readonly op: Operation;
  readonly reason: Reason;
  readonly code: ArgusErrorCode;
  readonly statusCode: number;
  readonly problem?: Problem;
  readonly detail: string;

  constructor(init: ArgusErrorInit) {
    const detail = init.detail ?? '';
    const message = detail ? `argus: ${init.op}: ${init.reason}: ${detail}` : `argus: ${init.op}: ${init.reason}`;
    super(message, init.cause !== undefined ? { cause: init.cause } : undefined);
    this.name = 'ArgusError';
    this.op = init.op;
    this.reason = init.reason;
    this.code = init.code;
    this.statusCode = init.statusCode ?? 0;
    this.detail = detail;
    if (init.problem !== undefined) {
      this.problem = init.problem;
    }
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
    this.message = `argus: invalid configuration: ${detail}`;
  }
}
