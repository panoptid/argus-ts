/**
 * Replacement placeholder used for secrets and phone-like values in logs and redacted output.
 */
export const REDACTED = '***REDACTED***';

const MAX_DETAIL_CHARS = 256;
const MAX_URL_CHARS = 200;
const RATE_LIMIT_INTERVAL_MS = 10_000;
const NUMERIC_REDACT_THRESHOLD = 10_000_000;

const BEARER_PATTERN = /\bBearer\s+[^\s"',;]+/gi;
// NUL marks where invisible characters were stripped, see `stripInvisible`.
// eslint-disable-next-line no-control-regex
const ARGUS_TOKEN_PATTERN = /arg_(?:\0?[A-Za-z0-9_-]){8,}/g;
// Single linear-time keep-first alternation (no ambiguous nested quantifiers):
// 1. Keep UUIDs, versioned entity hashes (`v<N>:<64-hex>`), and ISO 8601 dates/datetimes intact.
// 2. Redact phone-like runs (`+` and 7+ digits with space/dash/paren/dot separators, 8+ formatted
//    digits without dots, or 8+ contiguous digits) so bare IPv4 addresses and dotted versions
//    are never over-redacted.
const KEEP_UUID =
  '(?<![0-9A-Za-z])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![0-9A-Za-z])';
const KEEP_ENTITY_HASH = '(?<![0-9A-Za-z])v[1-9][0-9]*:[0-9a-f]{64}(?![0-9A-Za-z])';
const KEEP_ISO_DATETIME =
  '(?<![0-9])[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])(?:[Tt ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]{1,9})?(?:[Zz]|[+-][0-9]{2}:?[0-9]{2})?)?(?![0-9])';
const PHONE_PLUS = '\\+\\(?[0-9](?:[ \\u00A0\\-\\u2010-\\u2015.()]{0,3}[0-9]){6,}';
const PHONE_FORMATTED =
  '(?<![0-9A-Za-z\\-\\u2010-\\u2015])(?:\\((?=[0-9]{1,5}\\)))?[0-9](?:[ \\u00A0\\-\\u2010-\\u2015()]{0,3}[0-9]){7,}';
const PHONE_CONTIGUOUS = '[0-9]{8,}';
const PHONE_OR_KEEP_PATTERN = new RegExp(
  `(${KEEP_UUID}|${KEEP_ENTITY_HASH}|${KEEP_ISO_DATETIME})|${PHONE_PLUS}|${PHONE_FORMATTED}|${PHONE_CONTIGUOUS}`,
  'g',
);
// Matches ANSI/VT escape sequences: 7-bit/8-bit CSI, OSC, DCS/SOS/PM/APC, and 2-byte Fe escapes.
// Every character class inside repeated groups is disjoint and excludes ESC/8-bit introducers so
// scanning runs in linear time even on unterminated adversarial sequences (e.g. repeated ESC ]).
// eslint-disable-next-line no-control-regex
const ANSI_ESCAPE_PATTERN =
  /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])|\x9b[0-?]*[ -/]*[@-~]|\x9d[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)/g;
const WHITESPACE_CONTROL_CHARS_PATTERN = /[\t\n\v\f\r]/g;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_PATTERN = /[\u0000-\u001F\u007F-\u009F\p{Cf}]/gu;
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

function stripAnsiEscapes(text: string, replacement = ''): string {
  if (text.includes('\x1b') || text.includes('\x9b') || text.includes('\x9d')) {
    return text.replace(ANSI_ESCAPE_PATTERN, replacement);
  }
  return text;
}

/**
 * Strips ANSI/VT escapes and control/format characters. Where they stood between a letter and a
 * digit or `(`, one NUL is left so that a phone number after them still starts on a boundary
 * (`tel\x07202-555-0100`); the caller removes it.
 */
function stripInvisible(text: string): string {
  const spaced = text.replace(WHITESPACE_CONTROL_CHARS_PATTERN, ' ');
  const plain = stripAnsiEscapes(spaced, '\0').replace(CONTROL_CHARS_PATTERN, '\0');
  if (!plain.includes('\0')) {
    return plain;
  }
  return plain.replace(/\0+/g, (run: string, offset: number) =>
    /[A-Za-z]/.test(plain.charAt(offset - 1)) && /[0-9(]/.test(plain.charAt(offset + run.length)) ? '\0' : '',
  );
}

/**
 * Returns a pure redactor function whose secret list is captured in a closure,
 * inaccessible to debuggers or object serializers.
 *
 * Masks configured secrets (`apiKey`, `hmacSecret`), Bearer tokens, `arg_*`
 * tokens, and phone-like runs while preserving UUIDs, versioned entity hashes,
 * ISO dates/datetimes, and bare IPv4/IPv6 addresses; strips ANSI/VT escape
 * sequences and C0/C1/Cf control characters; bounds length.
 */
export function createRedactor(secrets: readonly string[] = [], maxLength = MAX_DETAIL_CHARS): Redactor {
  const uniqueSecrets = Array.from(
    new Set(secrets.filter((secret): secret is string => typeof secret === 'string' && secret.length > 0)),
  ).sort((a, b) => b.length - a.length);

  const maskConfiguredSecrets = (value: string): string => {
    let out = value;
    for (const secret of uniqueSecrets) {
      if (out.includes(secret)) {
        out = out.split(secret).join(REDACTED);
      }
    }
    return out;
  };

  // Matches the secrets with the NUL marks that `stripInvisible` may leave inside them.
  const splitSecrets =
    uniqueSecrets.length > 0
      ? new RegExp(
          uniqueSecrets
            .map((secret) =>
              secret
                .split('')
                .map((ch) => ch.replace(/[\\^$.*+?()[\]{}|/-]/, '\\$&'))
                .join('\0?'),
            )
            .join('|'),
          'g',
        )
      : undefined;

  return (input: string): string => {
    // Callers pass `err.message` / `err.name`, which JavaScript does not guarantee to be strings.
    let text: string;
    try {
      if (typeof input === 'number') {
        return Number.isFinite(input) && Math.abs(input) >= NUMERIC_REDACT_THRESHOLD ? REDACTED : String(input);
      }
      text = typeof input === 'string' ? input : String(input);
    } catch {
      return '[unserializable]';
    }
    // Mask configured secrets before normalizing whitespace so multi-line secrets match verbatim.
    text = maskConfiguredSecrets(text);
    // Strip ANSI/VT escape sequences, normalize ASCII whitespace controls to spaces, and strip
    // remaining C0/C1/Cf controls so secrets, tokens, or phone numbers split by escape codes or
    // invisible control/format characters are caught on pattern matching.
    text = stripInvisible(text);
    const joined = text.replaceAll('\0', '');
    if (splitSecrets && uniqueSecrets.some((secret) => joined.includes(secret))) {
      text = text.replace(splitSecrets, REDACTED);
    }
    text = text.replace(BEARER_PATTERN, `Bearer ${REDACTED}`);
    text = text.replace(ARGUS_TOKEN_PATTERN, REDACTED);
    text = text.replace(PHONE_OR_KEEP_PATTERN, (match, keep: string | undefined) =>
      keep !== undefined ? match : REDACTED,
    );
    return truncateClean(text.replaceAll('\0', ''), maxLength);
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
 * Removes ANSI/VT escape sequences, control characters, and Unicode formatting characters
 * (e.g., bidi overrides) from untrusted server strings before displaying them in a terminal.
 */
export function sanitizeTerminalText(input: string, limit = 80): string {
  const cleaned = stripAnsiEscapes(input).replace(/\s+/g, ' ').replace(TERMINAL_UNSAFE_PATTERN, '');
  return truncateClean(cleaned, limit);
}

function redactValue(value: unknown, redact: Redactor, depth: number): unknown {
  if (typeof value === 'string') {
    return redact(value);
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) && Math.abs(value) >= NUMERIC_REDACT_THRESHOLD ? REDACTED : value;
  }
  if (typeof value === 'boolean' || value === null || value === undefined) {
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
