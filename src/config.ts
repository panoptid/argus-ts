import { InvalidConfigError } from './errors.js';
import { asciiLower, asciiUpper, isValidKeyVersion } from './hash.js';
import { REDACTED } from './redact.js';

export const DEFAULT_BASE_URL = 'https://api.panoptid.online';
export const DEFAULT_HMAC_KEY_VERSION = 'v1';
export const DEFAULT_PHONE_PREFIX_DIGITS = 5;
export const DEFAULT_CONNECT_TIMEOUT_MS = 300;
export const DEFAULT_EVAL_TIMEOUT_MS = 500;
export const DEFAULT_EVENTS_TIMEOUT_MS = 1000;
export const DEFAULT_NETINTEL_TIMEOUT_MS = 1000;
export const DEFAULT_BREAKER_FAILURE_THRESHOLD = 5;
export const DEFAULT_BREAKER_OPEN_DURATION_MS = 15_000;
export const DEFAULT_BREAKER_MISCONFIGURATION_THRESHOLD = 2;
export const DEFAULT_BREAKER_MAX_RETRY_AFTER_MS = 30_000;
export const DEFAULT_MAX_ASYNC_OUTCOMES = 256;

export const MIN_TIMEOUT_MS = 20;
export const MAX_TIMEOUT_MS = 10_000;
export const MIN_PHONE_PREFIX_DIGITS = 2;
export const MAX_PHONE_PREFIX_DIGITS = 7;
export const MIN_BREAKER_OPEN_DURATION_MS = 1_000;
export const MAX_BREAKER_OPEN_DURATION_MS = 3_600_000; // 1 hour
export const MAX_RETRY_AFTER_MS = 300_000; // 5 minutes
export const MAX_BREAKER_THRESHOLD = 1_000;
export const MAX_ASYNC_OUTCOMES_CAP = 100_000;

const API_KEY_PATTERN = /^[\x21-\x7E]+$/;
const IDEMPOTENCY_PREFIX_PATTERN = /^[A-Za-z0-9._:-]{0,64}$/;
const COUNTRY_ISO_PATTERN = /^[A-Z]{2}$/;
// eslint-disable-next-line no-control-regex
const URL_UNSAFE_CHARS_PATTERN = /[\u0000-\u0020\u007F]/;

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

/**
 * User-supplied configuration for `new ArgusClient(config, options?)`.
 * Only `apiKey` and `hmacSecret` are required unless `disabled: true`.
 */
export interface ArgusConfig {
  /** Base URL of the Argus endpoint. HTTPS required except localhost, 127.0.0.1, [::1]. */
  readonly baseUrl?: string;
  /** Bearer API key issued for your application. */
  readonly apiKey?: string;
  /** Secret used for local HMAC-SHA256 hashing of entity identifiers (used byte-for-byte). */
  readonly hmacSecret?: string;
  /** Label of `hmacSecret` (`v1`, `v2`, ...). Default: `'v1'`. */
  readonly hmacKeyVersion?: string;
  /** Default ISO 3166-1 alpha-2 country used to read phone numbers in national format. */
  readonly defaultCountryIso?: string;
  /** Leading E.164 digits sent in clear as `phone_prefix`, clamped to 2..7. Default: 5. */
  readonly phonePrefixDigits?: number;
  /**
   * Reserved cross-SDK compatibility option (clamped 20..10000, <= evalTimeoutMs). Default: 300.
   * Node.js / Bun `fetch` applies a single total request deadline via `evalTimeoutMs`,
   * `eventsTimeoutMs`, and `netIntelTimeoutMs`.
   */
  readonly connectTimeoutMs?: number;
  /** Evaluation call timeout in ms (clamped 20..10000). Default: 500. */
  readonly evalTimeoutMs?: number;
  /** Outcome report timeout in ms (clamped 20..10000). Default: 1000. */
  readonly eventsTimeoutMs?: number;
  /** NetIntel and Lookup call timeout in ms (clamped 20..10000). Default: 1000. */
  readonly netIntelTimeoutMs?: number;
  /** Consecutive transport/5xx failures that open a route's circuit breaker. Default: 5. */
  readonly breakerFailureThreshold?: number;
  /** Open duration of the circuit breaker in ms (clamped 1000..3600000). Default: 15000. */
  readonly breakerOpenDurationMs?: number;
  /** Consecutive 401/403/404 responses that open a route's circuit breaker. Default: 2. */
  readonly breakerMisconfigurationThreshold?: number;
  /** Maximum backoff imposed by HTTP 429 `Retry-After` in ms (clamped 1000..300000). Default: 30000. */
  readonly breakerMaxRetryAfterMs?: number;
  /** Optional prefix prepended to `Idempotency-Key` headers (<= 64 chars of `[A-Za-z0-9._:-]`). */
  readonly idempotencyKeyPrefix?: string;
  /** Maximum in-flight calls accepted by `recordOutcomeAsync`. Default: 256. */
  readonly maxAsyncOutcomes?: number;
  /** When true, every evaluation fails open immediately without network access or credential validation. */
  readonly disabled?: boolean;
}

/**
 * Validated, normalized, immutable configuration.
 */
export interface ResolvedConfig {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly hmacSecret: string;
  readonly hmacKeyVersion: string;
  readonly defaultCountryIso: string | undefined;
  readonly phonePrefixDigits: number;
  readonly connectTimeoutMs: number;
  readonly evalTimeoutMs: number;
  readonly eventsTimeoutMs: number;
  readonly netIntelTimeoutMs: number;
  readonly breakerFailureThreshold: number;
  readonly breakerOpenDurationMs: number;
  readonly breakerMisconfigurationThreshold: number;
  readonly breakerMaxRetryAfterMs: number;
  readonly idempotencyKeyPrefix: string;
  readonly maxAsyncOutcomes: number;
  readonly disabled: boolean;
}

function clampInt(value: number | undefined, defaultValue: number, minValue: number, maxValue: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return defaultValue;
  }
  return Math.min(Math.max(Math.trunc(value), minValue), maxValue);
}

export function clampPrefixDigits(digits: number | undefined): number {
  const effective =
    typeof digits === 'number' && Number.isFinite(digits) && digits > 0
      ? Math.trunc(digits)
      : DEFAULT_PHONE_PREFIX_DIGITS;
  return Math.min(Math.max(effective, MIN_PHONE_PREFIX_DIGITS), MAX_PHONE_PREFIX_DIGITS);
}

/**
 * Canonicalizes an ISO 3166-1 alpha-2 country code using ASCII-only uppercasing.
 * Returns `undefined` when invalid or blank.
 */
export function parseCountryIso(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') {
    return undefined;
  }
  const iso = asciiUpper(raw.trim());
  return COUNTRY_ISO_PATTERN.test(iso) ? iso : undefined;
}

/**
 * Validates and normalizes `baseUrl`. Never quotes the raw input in error messages
 * because a misconfigured URL may contain credentials.
 */
export function normalizeBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === '') {
    throw new InvalidConfigError(`baseUrl must be an absolute URL such as ${DEFAULT_BASE_URL}`);
  }
  if (URL_UNSAFE_CHARS_PATTERN.test(trimmed)) {
    throw new InvalidConfigError('baseUrl must not contain whitespace or control characters');
  }
  if (trimmed.includes('?') || trimmed.includes('#')) {
    throw new InvalidConfigError('baseUrl must not contain a query string or a fragment');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new InvalidConfigError(`baseUrl must be an absolute URL such as ${DEFAULT_BASE_URL}`);
  }

  if (!parsed.hostname) {
    throw new InvalidConfigError(`baseUrl must be an absolute URL such as ${DEFAULT_BASE_URL}`);
  }
  if (parsed.username !== '' || parsed.password !== '' || trimmed.includes('@')) {
    throw new InvalidConfigError('baseUrl must not contain credentials');
  }

  const scheme = asciiLower(parsed.protocol.replace(/:$/, ''));
  const hostnameLower = asciiLower(parsed.hostname);
  if (scheme === 'http') {
    if (!LOOPBACK_HOSTS.has(hostnameLower)) {
      throw new InvalidConfigError(
        'baseUrl must use https://; plain http:// is accepted only for localhost, 127.0.0.1 and [::1]',
      );
    }
  } else if (scheme !== 'https') {
    throw new InvalidConfigError('baseUrl must use https://');
  }

  // `parsed.host` includes normalized host + explicit non-default port.
  // Preserve explicit port if specified in input (or parsed.host).
  const hostLower = asciiLower(parsed.host);
  const path = parsed.pathname.replace(/\/+$/, '');
  return `${scheme}://${hostLower}${path}`;
}

/**
 * Validates `config`, applies defaults, clamps bounds, and returns a frozen `ResolvedConfig`.
 */
export function normalizeConfig(config: ArgusConfig): ResolvedConfig {
  const disabled = config.disabled === true;
  const evalTimeoutMs = clampInt(config.evalTimeoutMs, DEFAULT_EVAL_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const connectTimeoutMs = Math.min(
    clampInt(config.connectTimeoutMs, DEFAULT_CONNECT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
    evalTimeoutMs,
  );
  const eventsTimeoutMs = clampInt(config.eventsTimeoutMs, DEFAULT_EVENTS_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS);
  const netIntelTimeoutMs = clampInt(
    config.netIntelTimeoutMs,
    DEFAULT_NETINTEL_TIMEOUT_MS,
    MIN_TIMEOUT_MS,
    MAX_TIMEOUT_MS,
  );
  const phonePrefixDigits = clampPrefixDigits(config.phonePrefixDigits);
  const breakerFailureThreshold = clampInt(
    config.breakerFailureThreshold,
    DEFAULT_BREAKER_FAILURE_THRESHOLD,
    1,
    MAX_BREAKER_THRESHOLD,
  );
  const breakerOpenDurationMs = clampInt(
    config.breakerOpenDurationMs,
    DEFAULT_BREAKER_OPEN_DURATION_MS,
    MIN_BREAKER_OPEN_DURATION_MS,
    MAX_BREAKER_OPEN_DURATION_MS,
  );
  const breakerMisconfigurationThreshold = clampInt(
    config.breakerMisconfigurationThreshold,
    DEFAULT_BREAKER_MISCONFIGURATION_THRESHOLD,
    1,
    MAX_BREAKER_THRESHOLD,
  );
  const breakerMaxRetryAfterMs = clampInt(
    config.breakerMaxRetryAfterMs,
    DEFAULT_BREAKER_MAX_RETRY_AFTER_MS,
    MIN_BREAKER_OPEN_DURATION_MS,
    MAX_RETRY_AFTER_MS,
  );
  const maxAsyncOutcomes = clampInt(
    config.maxAsyncOutcomes,
    DEFAULT_MAX_ASYNC_OUTCOMES,
    1,
    MAX_ASYNC_OUTCOMES_CAP,
  );

  const rawBaseUrl = typeof config.baseUrl === 'string' && config.baseUrl !== '' ? config.baseUrl : DEFAULT_BASE_URL;
  const rawKeyVersion =
    typeof config.hmacKeyVersion === 'string' && config.hmacKeyVersion !== ''
      ? config.hmacKeyVersion
      : DEFAULT_HMAC_KEY_VERSION;
  const rawApiKey = typeof config.apiKey === 'string' ? config.apiKey.trim() : '';
  const rawHmacSecret = typeof config.hmacSecret === 'string' ? config.hmacSecret : '';
  const rawPrefix = typeof config.idempotencyKeyPrefix === 'string' ? config.idempotencyKeyPrefix : '';

  if (disabled) {
    let baseUrl = DEFAULT_BASE_URL;
    try {
      baseUrl = normalizeBaseUrl(rawBaseUrl);
    } catch {
      baseUrl = DEFAULT_BASE_URL;
    }
    return Object.freeze({
      baseUrl,
      apiKey: rawApiKey,
      hmacSecret: rawHmacSecret,
      hmacKeyVersion: isValidKeyVersion(rawKeyVersion) ? rawKeyVersion : DEFAULT_HMAC_KEY_VERSION,
      defaultCountryIso: parseCountryIso(config.defaultCountryIso),
      phonePrefixDigits,
      connectTimeoutMs,
      evalTimeoutMs,
      eventsTimeoutMs,
      netIntelTimeoutMs,
      breakerFailureThreshold,
      breakerOpenDurationMs,
      breakerMisconfigurationThreshold,
      breakerMaxRetryAfterMs,
      idempotencyKeyPrefix: IDEMPOTENCY_PREFIX_PATTERN.test(rawPrefix) ? rawPrefix : '',
      maxAsyncOutcomes,
      disabled: true,
    });
  }

  const baseUrl = normalizeBaseUrl(rawBaseUrl);

  if (rawApiKey === '') {
    throw new InvalidConfigError('apiKey is required');
  }
  if (!API_KEY_PATTERN.test(rawApiKey)) {
    throw new InvalidConfigError('apiKey must consist of visible ASCII characters');
  }
  if (rawHmacSecret === '') {
    throw new InvalidConfigError('hmacSecret is required; generate one with: openssl rand -hex 32');
  }
  if (!isValidKeyVersion(rawKeyVersion)) {
    throw new InvalidConfigError('hmacKeyVersion must match ^v[1-9][0-9]*$');
  }
  if (!IDEMPOTENCY_PREFIX_PATTERN.test(rawPrefix)) {
    throw new InvalidConfigError('idempotencyKeyPrefix must match ^[A-Za-z0-9._:-]{0,64}$');
  }

  let defaultCountryIso: string | undefined;
  if (config.defaultCountryIso !== undefined && config.defaultCountryIso !== '') {
    defaultCountryIso = parseCountryIso(config.defaultCountryIso);
    if (!defaultCountryIso) {
      throw new InvalidConfigError('defaultCountryIso must be a two-letter ISO 3166-1 code');
    }
  }

  return Object.freeze({
    baseUrl,
    apiKey: rawApiKey,
    hmacSecret: rawHmacSecret,
    hmacKeyVersion: rawKeyVersion,
    defaultCountryIso,
    phonePrefixDigits,
    connectTimeoutMs,
    evalTimeoutMs,
    eventsTimeoutMs,
    netIntelTimeoutMs,
    breakerFailureThreshold,
    breakerOpenDurationMs,
    breakerMisconfigurationThreshold,
    breakerMaxRetryAfterMs,
    idempotencyKeyPrefix: rawPrefix,
    maxAsyncOutcomes,
    disabled: false,
  });
}

/**
 * Returns a frozen copy of a resolved configuration with `apiKey` and `hmacSecret` masked.
 */
export function redactConfig(cfg: ResolvedConfig): ResolvedConfig {
  return Object.freeze({
    ...cfg,
    apiKey: cfg.apiKey ? REDACTED : '',
    hmacSecret: cfg.hmacSecret ? REDACTED : '',
  });
}

function parseOptionalInt(value: string | undefined): number | undefined {
  if (value === undefined || value.trim() === '') {
    return undefined;
  }
  const n = Number(value.trim());
  return Number.isInteger(n) ? n : undefined;
}

function parseOptionalBool(value: string | undefined): boolean | undefined {
  if (value === undefined || value.trim() === '') {
    return undefined;
  }
  const lower = asciiLower(value.trim());
  if (lower === '1' || lower === 'true' || lower === 'yes' || lower === 'on') {
    return true;
  }
  if (lower === '0' || lower === 'false' || lower === 'no' || lower === 'off') {
    return false;
  }
  return undefined;
}

/**
 * Builds an `ArgusConfig` object from `ARGUS_*` environment variables with optional overrides.
 */
export function configFromEnv(
  overrides: ArgusConfig = {},
  env: Readonly<Record<string, string | undefined>> = process.env,
): ArgusConfig {
  const enabledFlag = parseOptionalBool(env.ARGUS_ENABLED);
  const disabledFlag = parseOptionalBool(env.ARGUS_DISABLED);
  const envDisabled = disabledFlag !== undefined ? disabledFlag : enabledFlag !== undefined ? !enabledFlag : undefined;

  return {
    ...(env.ARGUS_BASE_URL ? { baseUrl: env.ARGUS_BASE_URL } : {}),
    ...(env.ARGUS_API_KEY ? { apiKey: env.ARGUS_API_KEY } : {}),
    ...(env.ARGUS_HMAC_SECRET ? { hmacSecret: env.ARGUS_HMAC_SECRET } : {}),
    ...(env.ARGUS_HMAC_KEY_VERSION ? { hmacKeyVersion: env.ARGUS_HMAC_KEY_VERSION } : {}),
    ...(env.ARGUS_DEFAULT_COUNTRY_ISO ? { defaultCountryIso: env.ARGUS_DEFAULT_COUNTRY_ISO } : {}),
    ...(parseOptionalInt(env.ARGUS_PHONE_PREFIX_DIGITS) !== undefined
      ? { phonePrefixDigits: parseOptionalInt(env.ARGUS_PHONE_PREFIX_DIGITS) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_CONNECT_TIMEOUT_MS) !== undefined
      ? { connectTimeoutMs: parseOptionalInt(env.ARGUS_CONNECT_TIMEOUT_MS) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_EVAL_TIMEOUT_MS) !== undefined
      ? { evalTimeoutMs: parseOptionalInt(env.ARGUS_EVAL_TIMEOUT_MS) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_EVENTS_TIMEOUT_MS) !== undefined
      ? { eventsTimeoutMs: parseOptionalInt(env.ARGUS_EVENTS_TIMEOUT_MS) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_NETINTEL_TIMEOUT_MS) !== undefined
      ? { netIntelTimeoutMs: parseOptionalInt(env.ARGUS_NETINTEL_TIMEOUT_MS) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_BREAKER_FAILURE_THRESHOLD) !== undefined
      ? { breakerFailureThreshold: parseOptionalInt(env.ARGUS_BREAKER_FAILURE_THRESHOLD) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_BREAKER_OPEN_DURATION_MS) !== undefined
      ? { breakerOpenDurationMs: parseOptionalInt(env.ARGUS_BREAKER_OPEN_DURATION_MS) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_BREAKER_MISCONFIGURATION_THRESHOLD) !== undefined
      ? { breakerMisconfigurationThreshold: parseOptionalInt(env.ARGUS_BREAKER_MISCONFIGURATION_THRESHOLD) }
      : {}),
    ...(parseOptionalInt(env.ARGUS_BREAKER_MAX_RETRY_AFTER_MS) !== undefined
      ? { breakerMaxRetryAfterMs: parseOptionalInt(env.ARGUS_BREAKER_MAX_RETRY_AFTER_MS) }
      : {}),
    ...(env.ARGUS_IDEMPOTENCY_KEY_PREFIX ? { idempotencyKeyPrefix: env.ARGUS_IDEMPOTENCY_KEY_PREFIX } : {}),
    ...(parseOptionalInt(env.ARGUS_MAX_ASYNC_OUTCOMES) !== undefined
      ? { maxAsyncOutcomes: parseOptionalInt(env.ARGUS_MAX_ASYNC_OUTCOMES) }
      : {}),
    ...(envDisabled !== undefined ? { disabled: envDisabled } : {}),
    ...overrides,
  };
}
