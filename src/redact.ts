/**
 * Replacement placeholder used for secrets and phone-like values in logs and redacted output.
 */
export const REDACTED = '***REDACTED***';

const MAX_DETAIL_CHARS = 256;
const MAX_URL_CHARS = 200;
const RATE_LIMIT_INTERVAL_MS = 10_000;

const BEARER_PATTERN = /\bBearer\s+[^\s"',;]+/gi;
const ARGUS_TOKEN_PATTERN = /\barg_[A-Za-z0-9_-]{6,}/g;
const LONG_DIGITS_PATTERN = /(?<![0-9A-Za-z-])\+?[0-9]{8,}(?![0-9A-Za-z])/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_PATTERN = /[\u0000-\u001F\u007F]/g;
// eslint-disable-next-line no-control-regex
const URL_CONTROL_CHARS_PATTERN = /[\u0000-\u001F\u007F-\u009F]/g;
const URL_BIDI_AND_FORMAT_PATTERN = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\p{Cf}]/gu;
// eslint-disable-next-line no-control-regex
const TERMINAL_UNSAFE_PATTERN = /[\u0000-\u001F\u007F-\u009F\uFFFD\p{Cf}]/gu;

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

/**
 * Minimal logger interface compatible with Pino, Winston, Bunyan, NestJS Logger,
 * console, or a custom sink.
 */
export interface ArgusLogger {
  debug?(message: string, context?: Record<string, unknown>): void;
  info?(message: string, context?: Record<string, unknown>): void;
  warn?(message: string, context?: Record<string, unknown>): void;
  error?(message: string, context?: Record<string, unknown>): void;
  log?(level: LogLevel, message: string, context?: Record<string, unknown>): void;
}

export type Redactor = (text: string) => string;

/**
 * Truncates text cleanly without splitting UTF-16 surrogate pairs.
 */
function truncateClean(text: string, maxChars: number): string {
  if (text.length <= maxChars) {
    return text;
  }
  let end = maxChars;
  // Avoid leaving an unpaired high surrogate at the cut boundary.
  const code = text.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) {
    end -= 1;
  }
  return `${text.slice(0, end)}...`;
}

/**
 * Returns a pure redactor function whose secret list is captured in a closure,
 * inaccessible to debuggers or object serializers.
 *
 * Masks configured secrets (`apiKey`, `hmacSecret`), Bearer tokens, `arg_*`
 * tokens, and 8+ digit phone-like runs; replaces control characters; bounds length.
 */
export function createRedactor(secrets: readonly string[] = [], maxLength = MAX_DETAIL_CHARS): Redactor {
  const uniqueSecrets = Array.from(
    new Set(secrets.filter((secret): secret is string => typeof secret === 'string' && secret.length > 0)),
  ).sort((a, b) => b.length - a.length);

  return (input: string): string => {
    // Callers pass `err.message` / `err.name`, which JavaScript does not guarantee to be strings.
    let text: string;
    try {
      text = typeof input === 'string' ? input : String(input);
    } catch {
      return '[unserializable]';
    }
    for (const secret of uniqueSecrets) {
      if (text.includes(secret)) {
        text = text.split(secret).join(REDACTED);
      }
    }
    text = text.replace(BEARER_PATTERN, `Bearer ${REDACTED}`);
    text = text.replace(ARGUS_TOKEN_PATTERN, REDACTED);
    text = text.replace(LONG_DIGITS_PATTERN, REDACTED);
    text = text.replace(CONTROL_CHARS_PATTERN, ' ');
    return truncateClean(text, maxLength);
  };
}

/**
 * Makes a rejected or user-supplied URL safe to display by redacting credentials
 * (`user:pass@`), query strings, fragments, and `arg_*` tokens, percent-encoding
 * C0/C1 control chars, stripping Unicode Bidi/format controls, and bounding length
 * to 200 characters.
 */
export function redactUrl(raw: string): string {
  let url = raw.replace(URL_BIDI_AND_FORMAT_PATTERN, '');
  url = url.replace(URL_CONTROL_CHARS_PATTERN, (ch) => {
    return `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`;
  });
  url = url.replace(/^((?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\/)?[^/?#]*@/, '$1[REDACTED]@');
  url = url.replace(/[?#][\s\S]*$/, '?[REDACTED]');
  url = url.replace(ARGUS_TOKEN_PATTERN, REDACTED);
  return truncateClean(url, MAX_URL_CHARS);
}

/**
 * Removes control characters and Unicode formatting characters (e.g., bidi overrides)
 * from untrusted server strings before displaying them in a terminal.
 */
export function sanitizeTerminalText(input: string, limit = 80): string {
  const cleaned = input.replace(/\s+/g, ' ').replace(TERMINAL_UNSAFE_PATTERN, '');
  return truncateClean(cleaned, limit);
}

function redactValue(value: unknown, redact: Redactor, depth: number): unknown {
  if (typeof value === 'string') {
    return redact(value);
  }
  if (typeof value === 'number' || typeof value === 'boolean' || value === null || value === undefined) {
    return value;
  }
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? 'Invalid Date' : value.toISOString();
  }
  if (depth >= 3) {
    return '[...]';
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, redact, depth + 1));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = redactValue(v, redact, depth + 1);
    }
    return out;
  }
  return `[${typeof value}]`;
}

/**
 * Internal logger wrapper that guarantees:
 * 1. Secrets, bearer tokens, `arg_*` tokens, and phone-like digit runs are always redacted.
 * 2. A broken or throwing logger sink never propagates an exception into caller flows.
 * 3. Without a custom logger, `error` records still go to stderr so misconfiguration is never silent.
 */
export class SafeLogger {
  readonly #sink: ArgusLogger | undefined;
  readonly #redact: Redactor;

  constructor(sink: ArgusLogger | undefined, redact: Redactor) {
    this.#sink = sink;
    this.#redact = redact;
  }

  redact(text: string): string {
    return this.#redact(text);
  }

  log(level: LogLevel, message: string, context?: Record<string, unknown>): void {
    try {
      const safeMessage = this.#redact(message);
      const safeContext = context ? (redactValue(context, this.#redact, 0) as Record<string, unknown>) : undefined;

      if (!this.#sink) {
        if (level === 'error') {
          const suffix = safeContext ? ` ${JSON.stringify(safeContext)}` : '';
          console.error(`[argus] ${safeMessage}${suffix}`);
        }
        return;
      }

      const method = this.#sink[level];
      if (typeof method === 'function') {
        method.call(this.#sink, safeMessage, safeContext);
        return;
      }
      if (typeof this.#sink.log === 'function') {
        this.#sink.log(level, safeMessage, safeContext);
      }
    } catch {
      // A broken logger must never break an OTP or login flow.
    }
  }

  toJSON(): Record<string, string> {
    return { logger: this.#sink ? 'custom' : 'default' };
  }

  [Symbol.for('nodejs.util.inspect.custom')](): Record<string, string> {
    return this.toJSON();
  }
}

/**
 * Allows at most one log record per interval and counts suppressed records in between.
 */
export class RateLimiter {
  #nextAllowedMs = 0;
  #suppressed = 0;
  readonly #intervalMs: number;

  constructor(intervalMs = RATE_LIMIT_INTERVAL_MS) {
    this.#intervalMs = intervalMs;
  }

  allow(nowMs: number): { allowed: boolean; suppressed: number } {
    if (nowMs < this.#nextAllowedMs) {
      this.#suppressed += 1;
      return { allowed: false, suppressed: 0 };
    }
    this.#nextAllowedMs = nowMs + this.#intervalMs;
    const suppressed = this.#suppressed;
    this.#suppressed = 0;
    return { allowed: true, suppressed };
  }
}
