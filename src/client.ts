import { createHash, randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import {
  BREAKER_STORE_TIMEOUT_MS,
  MemoryBreakerStore,
  ROUTE_EVALUATE,
  ROUTE_EVENTS,
  ROUTE_NETINTEL,
  RouteBreaker,
  SharedBreakerStore,
  type BreakerRoute,
} from './breaker.js';
import {
  MIN_BREAKER_OPEN_DURATION_MS,
  normalizeConfig,
  parseCountryIso,
  redactConfig,
  type ArgusConfig,
  type ResolvedConfig,
} from './config.js';
import { sanitizeContext } from './context.js';
import {
  ArgusError,
  describeProblem,
  markRedactedCause,
  parseProblem,
  problemHas,
  Reasons,
  redactErrorCause,
  redactProblem,
  redactStack,
  type ArgusErrorCode,
  type ArgusErrorInit,
  type Operation,
  type Problem,
  type Reason,
} from './errors.js';
import {
  asciiLower,
  canonicalAccount,
  canonicalDevice,
  EntityHasher,
} from './hash.js';
import { parseCanonicalIp } from './ip.js';
import {
  countryIsoFromPhonePrefix,
  DefaultPhoneNormalizer,
  isE164,
  safePhonePrefix,
  type PhoneNormalizer,
} from './phone/index.js';
import { createRedactor, RateLimiter, SafeLogger, type LogLevel, type Redactor } from './redact.js';
import {
  Actions,
  EventTypes,
  OutcomeTypes,
  type Action,
  type ArgusClientOptions,
  type Attestation,
  type CallOptions,
  type Channel,
  type Clock,
  type Decision,
  type Enrichment,
  type EvaluateInput,
  type EventOutcomeResult,
  type EventType,
  type FetchLike,
  type LookupCity,
  type LookupContinent,
  type LookupCountry,
  type LookupLocation,
  type LookupNetwork,
  type LookupOptions,
  type LookupPostal,
  type LookupResult,
  type LookupSubdivision,
  type MatchedRule,
  type NetIntel,
  type NetIntelGeo,
  type NetIntelNetType,
  type NetIntelNetwork,
  type OutcomeCallOptions,
  type OutcomeInput,
  type OutcomeType,
  type Shadow,
} from './types.js';
import { USER_AGENT, VERSION } from './version.js';

const MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MiB
const MAX_TOKEN_BYTES = 128;
const OUTCOME_RETRY_DELAY_MS = 250;
const MAX_CONCURRENT_ASYNC_OUTCOMES = 16;
const ARGUS_CLIENT_BRAND = Symbol.for('PANOPTID_ARGUS_CLIENT_INSTANCE');
const ARGUS_CLIENT_LOG_SYMBOL = Symbol.for('PANOPTID_ARGUS_CLIENT_LOG');
const ARGUS_CLIENT_REDACT_SYMBOL = Symbol.for('PANOPTID_ARGUS_CLIENT_REDACT');

const CHANNEL_SLUG_PATTERN = /^[a-z][a-z0-9_-]{1,31}$/;
const VALID_ATTESTATION_STATUSES = new Set<string>(['pass', 'fail', 'none']);
const VALID_ATTESTATION_PROVIDERS = new Set<string>([
  'app_attest',
  'play_integrity',
  'firebase_app_check',
  'custom',
]);
const VALID_OUTCOMES = new Set<string>([
  OutcomeTypes.OtpVerify,
  OutcomeTypes.OtpSendFailed,
  OutcomeTypes.LoginSucceeded,
  OutcomeTypes.LoginFailed,
  OutcomeTypes.FraudConfirmed,
  OutcomeTypes.FalsePositive,
]);

const JA4_PATTERN = /^[tq][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$/;
const UUID_V7_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_PATTERN = /[\u0000-\u001F\u007F-\u009F]/;
const HEADER_SAFE_ASCII_PATTERN = /^[\x20-\x7E]*$/;

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function isAction(value: unknown): value is Action {
  return value === Actions.Allow || value === Actions.Challenge || value === Actions.Block;
}

class ArgusDecision implements Decision {
  readonly decisionId: string;
  readonly decision: Action;
  readonly rulesetVersion: string;
  readonly reasons: readonly string[];
  readonly shadow: Shadow;
  readonly degraded: boolean;
  readonly degradedComponents: readonly string[];
  readonly degradedSignals: readonly string[];
  readonly enrichment: Enrichment;
  readonly failOpen: boolean;
  readonly failOpenReason?: Reason;
  readonly error?: ArgusError;

  constructor(init: {
    decisionId: string;
    decision: Action;
    rulesetVersion: string;
    reasons: readonly string[];
    shadow: Shadow;
    degraded: boolean;
    degradedComponents: readonly string[];
    degradedSignals: readonly string[];
    enrichment: Enrichment;
    failOpen: boolean;
    failOpenReason?: Reason;
    error?: ArgusError;
  }) {
    this.decisionId = init.decisionId;
    this.decision = init.decision;
    this.rulesetVersion = init.rulesetVersion;
    this.reasons = init.reasons;
    this.shadow = init.shadow;
    this.degraded = init.degraded;
    this.degradedComponents = init.degradedComponents;
    this.degradedSignals = init.degradedSignals;
    this.enrichment = init.enrichment;
    this.failOpen = init.failOpen;
    if (init.failOpenReason !== undefined) {
      this.failOpenReason = init.failOpenReason;
    }
    if (init.error !== undefined) {
      this.error = init.error;
    }
  }

  isAllowed(): boolean {
    return this.decision === Actions.Allow;
  }

  isChallenged(): boolean {
    return this.decision === Actions.Challenge;
  }

  isBlocked(): boolean {
    return this.decision === Actions.Block;
  }

  toJSON(): Record<string, unknown> {
    return {
      decision_id: this.decisionId,
      decision: this.decision,
      ruleset_version: this.rulesetVersion,
      reasons: this.reasons,
      shadow: {
        ...(this.shadow.decision !== undefined ? { decision: this.shadow.decision } : {}),
        matched_rules: this.shadow.matchedRules.map((rule) => ({
          rule_id: rule.ruleId,
          action: rule.action,
          reason_code: rule.reasonCode,
        })),
      },
      degraded: this.degraded,
      degraded_components: this.degradedComponents,
      degraded_signals: this.degradedSignals,
      enrichment: {
        ...(this.enrichment.ipCountryIso !== undefined ? { ip_country_iso: this.enrichment.ipCountryIso } : {}),
        ...(this.enrichment.asn !== undefined ? { asn: this.enrichment.asn } : {}),
        ...(this.enrichment.netType !== undefined ? { net_type: this.enrichment.netType } : {}),
        ...(this.enrichment.isTor !== undefined ? { is_tor: this.enrichment.isTor } : {}),
      },
      fail_open: this.failOpen,
      ...(this.failOpenReason !== undefined ? { fail_open_reason: this.failOpenReason } : {}),
    };
  }
}

function makeFailOpenDecision(error: ArgusError): Decision {
  return new ArgusDecision({
    decisionId: '',
    decision: Actions.Allow,
    rulesetVersion: '',
    reasons: [],
    shadow: { matchedRules: [] },
    degraded: true,
    degradedComponents: [],
    degradedSignals: [],
    enrichment: {},
    failOpen: true,
    failOpenReason: error.reason,
    error,
  });
}

function makeSkippedOutcome(error: ArgusError): EventOutcomeResult {
  return {
    accepted: false,
    deduplicated: false,
    skipped: true,
    reason: error.reason,
    error,
  };
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item): item is string => typeof item === 'string');
}

function parseDecisionPayload(raw: unknown): { decision: ArgusDecision; validVerdict: boolean } | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.decision !== 'string' || obj.decision === '') {
    return undefined;
  }
  if (!isAction(obj.decision)) {
    return {
      decision: new ArgusDecision({
        decisionId: '',
        decision: Actions.Allow,
        rulesetVersion: '',
        reasons: [],
        shadow: { matchedRules: [] },
        degraded: true,
        degradedComponents: [],
        degradedSignals: [],
        enrichment: {},
        failOpen: false,
      }),
      validVerdict: false,
    };
  }

  const shadowObj =
    obj.shadow && typeof obj.shadow === 'object' && !Array.isArray(obj.shadow)
      ? (obj.shadow as Record<string, unknown>)
      : undefined;
  const matchedRules: MatchedRule[] = [];
  if (shadowObj && Array.isArray(shadowObj.matched_rules)) {
    for (const item of shadowObj.matched_rules) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const r = item as Record<string, unknown>;
        if (typeof r.rule_id === 'string' && isAction(r.action) && typeof r.reason_code === 'string') {
          matchedRules.push({
            ruleId: r.rule_id,
            action: r.action,
            reasonCode: r.reason_code,
          });
        }
      }
    }
  }
  const shadow: Shadow = {
    ...(shadowObj && isAction(shadowObj.decision) ? { decision: shadowObj.decision } : {}),
    matchedRules,
  };

  const enrichObj =
    obj.enrichment && typeof obj.enrichment === 'object' && !Array.isArray(obj.enrichment)
      ? (obj.enrichment as Record<string, unknown>)
      : undefined;
  const enrichment: Enrichment = {
    ...(enrichObj && typeof enrichObj.ip_country_iso === 'string' && enrichObj.ip_country_iso !== ''
      ? { ipCountryIso: enrichObj.ip_country_iso }
      : {}),
    ...(enrichObj && typeof enrichObj.asn === 'number' && Number.isFinite(enrichObj.asn)
      ? { asn: enrichObj.asn }
      : {}),
    ...(enrichObj && typeof enrichObj.net_type === 'string' && enrichObj.net_type !== ''
      ? { netType: enrichObj.net_type }
      : {}),
    ...(enrichObj && typeof enrichObj.is_tor === 'boolean' ? { isTor: enrichObj.is_tor } : {}),
  };

  return {
    decision: new ArgusDecision({
      decisionId: typeof obj.decision_id === 'string' ? obj.decision_id : '',
      decision: obj.decision,
      rulesetVersion: typeof obj.ruleset_version === 'string' ? obj.ruleset_version : '',
      reasons: asStringArray(obj.reasons),
      shadow,
      degraded: obj.degraded === true,
      degradedComponents: asStringArray(obj.degraded_components),
      degradedSignals: asStringArray(obj.degraded_signals),
      enrichment,
      // These describe the SDK's own behaviour; a server can never spoof them.
      failOpen: false,
    }),
    validVerdict: true,
  };
}

function parseNetIntelPayload(raw: unknown): NetIntel | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.ip !== 'string' || obj.ip === '') {
    return undefined;
  }

  let geo: NetIntelGeo | undefined;
  if (obj.geo && typeof obj.geo === 'object' && !Array.isArray(obj.geo)) {
    const g = obj.geo as Record<string, unknown>;
    geo = {
      ...(typeof g.country_iso === 'string' && g.country_iso !== '' ? { countryIso: g.country_iso } : {}),
      ...(typeof g.city === 'string' && g.city !== '' ? { city: g.city } : {}),
      ...(typeof g.latitude === 'number' && Number.isFinite(g.latitude) ? { latitude: g.latitude } : {}),
      ...(typeof g.longitude === 'number' && Number.isFinite(g.longitude) ? { longitude: g.longitude } : {}),
    };
  }

  let network: NetIntelNetwork | undefined;
  if (obj.network && typeof obj.network === 'object' && !Array.isArray(obj.network)) {
    const n = obj.network as Record<string, unknown>;
    network = {
      asn: typeof n.asn === 'number' && Number.isFinite(n.asn) ? n.asn : 0,
      ...(typeof n.organization === 'string' && n.organization !== '' ? { organization: n.organization } : {}),
      ...(typeof n.registered_country === 'string' && n.registered_country !== ''
        ? { registeredCountry: n.registered_country }
        : {}),
    };
  }

  let netType: NetIntelNetType | undefined;
  if (obj.net_type && typeof obj.net_type === 'object' && !Array.isArray(obj.net_type)) {
    const nt = obj.net_type as Record<string, unknown>;
    netType = {
      kind: typeof nt.kind === 'string' ? nt.kind : '',
      isTor: nt.is_tor === true,
      isCloud: nt.is_cloud === true,
      cloudProvider: typeof nt.cloud_provider === 'string' ? nt.cloud_provider : '',
      peeringType: typeof nt.peering_type === 'string' ? nt.peering_type : '',
    };
  }

  return {
    ip: obj.ip,
    ...(geo !== undefined ? { geo } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(netType !== undefined ? { netType } : {}),
    degradedSignals: asStringArray(obj.degraded_signals),
  };
}

function parseLookupPayload(raw: unknown): LookupResult | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.ip !== 'string' || obj.ip === '') {
    return undefined;
  }

  let country: LookupCountry | undefined;
  if (obj.country && typeof obj.country === 'object' && !Array.isArray(obj.country)) {
    const c = obj.country as Record<string, unknown>;
    if (typeof c.iso_code === 'string') {
      country = {
        isoCode: c.iso_code,
        ...(typeof c.name === 'string' && c.name !== '' ? { name: c.name } : {}),
      };
    }
  }

  let continent: LookupContinent | undefined;
  if (obj.continent && typeof obj.continent === 'object' && !Array.isArray(obj.continent)) {
    const c = obj.continent as Record<string, unknown>;
    if (typeof c.code === 'string') {
      continent = {
        code: c.code,
        ...(typeof c.name === 'string' && c.name !== '' ? { name: c.name } : {}),
      };
    }
  }

  let city: LookupCity | undefined;
  if (obj.city && typeof obj.city === 'object' && !Array.isArray(obj.city)) {
    const c = obj.city as Record<string, unknown>;
    if (typeof c.name === 'string') {
      city = { name: c.name };
    }
  }

  let subdivisions: LookupSubdivision[] | undefined;
  if (Array.isArray(obj.subdivisions) && obj.subdivisions.length > 0) {
    subdivisions = [];
    for (const item of obj.subdivisions) {
      if (item && typeof item === 'object' && !Array.isArray(item)) {
        const s = item as Record<string, unknown>;
        subdivisions.push({
          ...(typeof s.iso_code === 'string' && s.iso_code !== '' ? { isoCode: s.iso_code } : {}),
          ...(typeof s.name === 'string' && s.name !== '' ? { name: s.name } : {}),
        });
      }
    }
  }

  let postal: LookupPostal | undefined;
  if (obj.postal && typeof obj.postal === 'object' && !Array.isArray(obj.postal)) {
    const p = obj.postal as Record<string, unknown>;
    if (typeof p.code === 'string') {
      postal = { code: p.code };
    }
  }

  let location: LookupLocation | undefined;
  if (obj.location && typeof obj.location === 'object' && !Array.isArray(obj.location)) {
    const l = obj.location as Record<string, unknown>;
    if (typeof l.latitude === 'number' && typeof l.longitude === 'number') {
      location = {
        latitude: l.latitude,
        longitude: l.longitude,
        ...(typeof l.accuracy_radius_km === 'number' ? { accuracyRadiusKm: l.accuracy_radius_km } : {}),
        ...(typeof l.time_zone === 'string' && l.time_zone !== '' ? { timeZone: l.time_zone } : {}),
      };
    }
  }

  let network: LookupNetwork | undefined;
  if (obj.network && typeof obj.network === 'object' && !Array.isArray(obj.network)) {
    const n = obj.network as Record<string, unknown>;
    network = {
      asn: typeof n.asn === 'number' && Number.isFinite(n.asn) ? n.asn : 0,
      ...(typeof n.as_name === 'string' && n.as_name !== '' ? { asName: n.as_name } : {}),
      ...(typeof n.as_country === 'string' && n.as_country !== '' ? { asCountry: n.as_country } : {}),
      routed: n.routed === true,
    };
  }

  const extended =
    obj.extended && typeof obj.extended === 'object' && !Array.isArray(obj.extended)
      ? (obj.extended as Record<string, unknown>)
      : undefined;

  return {
    ip: obj.ip,
    ...(country !== undefined ? { country } : {}),
    ...(continent !== undefined ? { continent } : {}),
    ...(city !== undefined ? { city } : {}),
    ...(subdivisions !== undefined ? { subdivisions } : {}),
    ...(postal !== undefined ? { postal } : {}),
    ...(location !== undefined ? { location } : {}),
    ...(network !== undefined ? { network } : {}),
    ...(extended !== undefined ? { extended } : {}),
  };
}

function formatWireTime(value: Date | number | undefined, fallbackMs: number): string {
  if (value instanceof Date && !Number.isNaN(value.getTime())) {
    return value.toISOString();
  }
  if (typeof value === 'number' && Number.isFinite(value) && value > 0) {
    return new Date(value).toISOString();
  }
  return new Date(fallbackMs).toISOString();
}

function sanitizeChannel(raw: string | undefined): Channel | undefined {
  if (typeof raw !== 'string') {
    return undefined;
  }
  const normalized = asciiLower(raw.trim());
  return CHANNEL_SLUG_PATTERN.test(normalized) ? normalized : undefined;
}

function sanitizeJa4(raw: string | undefined): string | undefined {
  if (typeof raw !== 'string') {
    return undefined;
  }
  const trimmed = raw.trim();
  return JA4_PATTERN.test(trimmed) ? trimmed : undefined;
}

function sanitizeAttestation(
  att: Attestation | undefined,
): { status: string; provider?: string; verified_at?: string } | undefined {
  if (!att) {
    return undefined;
  }
  const rawStatus = typeof att.status === 'string' ? asciiLower(att.status.trim()) : '';
  const rawProvider = typeof att.provider === 'string' ? asciiLower(att.provider.trim()) : '';
  const hasVerifiedAt =
    (att.verifiedAt instanceof Date && !Number.isNaN(att.verifiedAt.getTime())) ||
    (typeof att.verifiedAt === 'number' && Number.isFinite(att.verifiedAt) && att.verifiedAt > 0);

  if (rawStatus === '' && rawProvider === '' && !hasVerifiedAt) {
    return undefined;
  }

  let status = rawStatus;
  if (status === '') {
    status = 'none';
  } else if (!VALID_ATTESTATION_STATUSES.has(status)) {
    return undefined;
  }

  const out: { status: string; provider?: string; verified_at?: string } = { status };
  if (rawProvider !== '' && VALID_ATTESTATION_PROVIDERS.has(rawProvider)) {
    out.provider = rawProvider;
  }
  if (hasVerifiedAt) {
    out.verified_at = formatWireTime(att.verifiedAt, 0);
  }
  return out;
}

function sanitizeEventId(raw: string | undefined): string {
  const id = typeof raw === 'string' ? raw.trim() : '';
  if (id === '') {
    return `evt_${randomBytes(12).toString('hex')}`;
  }
  if (Buffer.byteLength(id, 'utf8') > MAX_TOKEN_BYTES || CONTROL_CHAR_PATTERN.test(id)) {
    return sha256Hex(id);
  }
  return id;
}

/**
 * Parses HTTP `Retry-After` header (delta seconds or HTTP date), clamped to `1000..limitMs`.
 */
export function parseRetryAfterMs(headerValue: string | null, nowMs: number, limitMs: number): number {
  const trimmed = (headerValue ?? '').trim();
  let durationMs = 0;
  if (/^[0-9]{1,10}$/.test(trimmed)) {
    durationMs = Number(trimmed) * 1000;
  } else if (trimmed !== '') {
    const parsedMs = Date.parse(trimmed);
    if (!Number.isNaN(parsedMs)) {
      durationMs = parsedMs - nowMs;
    }
  }
  return Math.min(Math.max(durationMs, MIN_BREAKER_OPEN_DURATION_MS), limitMs);
}

function safeErrorType(err: unknown): string {
  try {
    if (err instanceof Error) {
      return typeof err.name === 'string' && err.name !== '' ? err.name : 'Error';
    }
    return typeof err;
  } catch {
    return 'Error';
  }
}

class HardTimeoutError extends Error {
  constructor() {
    super('request timed out');
    this.name = 'HardTimeoutError';
  }
}

class CallerAbortError extends Error {
  readonly isTimeout: boolean;

  constructor(reason: unknown, redact: Redactor) {
    let isTimeout = false;
    let rawMessage: unknown = 'request canceled';
    try {
      if (reason instanceof Error) {
        try {
          const errName = reason.name;
          isTimeout = errName === 'TimeoutError' || errName === 'AbortTimeoutError';
        } catch {
          isTimeout = false;
        }
        try {
          rawMessage = reason.message;
        } catch {
          rawMessage = '[unserializable cause]';
        }
      }
    } catch {
      isTimeout = false;
      rawMessage = '[unserializable cause]';
    }
    const safeCause = reason !== undefined ? redactErrorCause(reason, redact) : undefined;
    super(redact(rawMessage as string), safeCause !== undefined ? { cause: safeCause } : undefined);
    this.name = 'CallerAbortError';
    this.isTimeout = isTimeout;
    if (typeof this.stack === 'string') {
      this.stack = redactStack(this.name, this.message, this.stack, redact);
    }
    markRedactedCause(this);
  }
}

class ResponseTooLargeError extends Error {
  constructor() {
    super('response body exceeds 1 MiB limit');
    this.name = 'ResponseTooLargeError';
  }
}

function abortReason(signal: AbortSignal): Error {
  try {
    return signal.reason instanceof Error ? signal.reason : new HardTimeoutError();
  } catch {
    return new HardTimeoutError();
  }
}

/**
 * Requests cancellation without waiting for it: `cancel()` on a teed body (`response.clone()`)
 * settles only when the other branch is cancelled too, which would stall fail-fast paths.
 */
function cancelSafely(target: { cancel?: () => unknown } | null | undefined): void {
  try {
    Promise.resolve(target?.cancel?.()).catch(() => {});
  } catch {
    // Swallow synchronous cancellation errors (e.g., locked, closed, or errored streams).
  }
}

function isRedirectRejection(err: unknown): boolean {
  try {
    if (!err || typeof err !== 'object') {
      return false;
    }
    const e = err as { message?: unknown; cause?: unknown };
    if (typeof e.message === 'string' && /redirect/i.test(e.message)) {
      return true;
    }
    if (e.cause && typeof e.cause === 'object') {
      const c = e.cause as { message?: unknown };
      if (typeof c.message === 'string' && /redirect/i.test(c.message)) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

async function readBoundedText(response: Response, maxBytes: number, signal?: AbortSignal): Promise<string> {
  if (signal?.aborted) {
    cancelSafely(response.body);
    throw abortReason(signal);
  }

  const rawContentLength = response.headers?.get?.('content-length')?.trim();
  if (rawContentLength && /^[0-9]+$/.test(rawContentLength)) {
    const declaredBytes = Number(rawContentLength);
    if (!Number.isNaN(declaredBytes) && declaredBytes > maxBytes) {
      cancelSafely(response.body);
      throw new ResponseTooLargeError();
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    let completed = false;
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    let onAbort: (() => void) | undefined;
    const abortPromise = signal
      ? new Promise<never>((_, reject) => {
          if (signal.aborted) {
            cancelSafely(reader);
            reject(abortReason(signal));
            return;
          }
          onAbort = () => {
            cancelSafely(reader);
            reject(abortReason(signal));
          };
          signal.addEventListener('abort', onAbort, { once: true });
        })
      : undefined;
    abortPromise?.catch(() => {});

    try {
      while (true) {
        if (signal?.aborted) {
          throw abortReason(signal);
        }
        const readPromise = reader.read();
        readPromise.catch(() => {});
        const { done, value } = abortPromise
          ? await Promise.race([readPromise, abortPromise])
          : await readPromise;
        if (signal?.aborted) {
          throw abortReason(signal);
        }
        if (done) {
          completed = true;
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            throw new ResponseTooLargeError();
          }
          chunks.push(value);
        }
      }
    } finally {
      if (signal && onAbort) {
        signal.removeEventListener('abort', onAbort);
      }
      if (!completed) {
        cancelSafely(reader);
      }
      try {
        reader.releaseLock();
      } catch {
        // Ignore if lock was already released.
      }
      if (!completed) {
        cancelSafely(response.body);
      }
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged);
  }

  let onAbort: (() => void) | undefined;
  const abortPromise = signal
    ? new Promise<never>((_, reject) => {
        if (signal.aborted) {
          reject(abortReason(signal));
          return;
        }
        onAbort = () => {
          reject(abortReason(signal));
        };
        signal.addEventListener('abort', onAbort, { once: true });
      })
    : undefined;
  abortPromise?.catch(() => {});

  let completed = false;
  try {
    const bufferPromise = response.arrayBuffer();
    bufferPromise.catch(() => {});
    const buffer = abortPromise ? await Promise.race([bufferPromise, abortPromise]) : await bufferPromise;
    if (signal?.aborted) {
      throw abortReason(signal);
    }
    if (buffer.byteLength > maxBytes) {
      throw new ResponseTooLargeError();
    }
    completed = true;
    return new TextDecoder('utf-8', { fatal: false }).decode(buffer);
  } finally {
    if (signal && onAbort) {
      signal.removeEventListener('abort', onAbort);
    }
    if (!completed) {
      cancelSafely(response.body);
    }
  }
}

interface HttpCall<T> {
  readonly op: Operation;
  readonly subject?: string;
  readonly method: 'GET' | 'POST';
  readonly path: string;
  readonly headers?: Record<string, string>;
  readonly body?: unknown;
  readonly timeoutMs: number;
  readonly expectedStatus: number;
  readonly parse: (parsedJson: unknown) => T | undefined;
}

class SafeClock implements Clock {
  readonly #inner: Clock;
  readonly #logger: SafeLogger;
  #loggedError = false;

  constructor(inner: Clock, logger: SafeLogger) {
    this.#inner = inner;
    this.#logger = logger;
  }

  now(): number {
    try {
      const value = this.#inner.now();
      if (typeof value === 'number' && Number.isFinite(value)) {
        return value;
      }
    } catch (err) {
      if (!this.#loggedError) {
        this.#loggedError = true;
        this.#logger.log('error', 'argus: Clock threw an error, falling back to system clock', {
          type: safeErrorType(err),
        });
      }
    }
    return Date.now();
  }
}

interface PendingAsyncOutcome {
  readonly input: OutcomeInput;
  readonly retried: boolean;
}

/**
 * Official PanoptID Argus client for Node.js 20+ and Bun.
 *
 * Create one instance per process, share it across request handlers, and call
 * `await client.shutdown()` on process exit to drain pending asynchronous outcomes.
 */
export class ArgusClient {
  readonly #cfg: ResolvedConfig;
  readonly #redactedCfg: ResolvedConfig;
  readonly #fetch: FetchLike;
  readonly #redact: Redactor;
  readonly #logger: SafeLogger;
  readonly #normalizer: PhoneNormalizer;
  readonly #clock: Clock;
  readonly #hasher: EntityHasher | undefined;
  readonly #authorize: (headers: Record<string, string>) => void;
  readonly #breakers: Record<BreakerRoute, RouteBreaker>;

  readonly #asyncQueue: PendingAsyncOutcome[] = [];
  readonly #retryTimers = new Set<ReturnType<typeof setTimeout>>();
  readonly #drainWaiters = new Set<() => void>();
  #activeAsyncWorkers = 0;
  #pendingAsyncCount = 0;
  #draining = 0;
  #closing = false;
  #droppedOutcomes = 0;

  readonly #dropLog = new RateLimiter();
  readonly #phoneLog = new RateLimiter();
  readonly #marketCountryLog = new RateLimiter();
  readonly #channelLog = new RateLimiter();
  readonly #contextLog = new RateLimiter();

  constructor(config: ArgusConfig, options: ArgusClientOptions = {}) {
    const resolved = normalizeConfig(config);
    this.#cfg = resolved;
    this.#redactedCfg = redactConfig(resolved);

    const redactor = createRedactor([resolved.apiKey, resolved.hmacSecret]);
    this.#redact = redactor;
    this.#logger = new SafeLogger(options.logger, redactor);
    this.#normalizer = options.phoneNormalizer ?? new DefaultPhoneNormalizer();

    const defaultClock: Clock = { now: () => Date.now() };
    this.#clock = options.clock ? new SafeClock(options.clock, this.#logger) : defaultClock;

    const fetchImpl = options.fetch ?? globalThis.fetch;
    this.#fetch = fetchImpl.bind(globalThis);

    const localStore = new MemoryBreakerStore(this.#clock);
    const sharedStore = options.breakerStore
      ? new SharedBreakerStore(options.breakerStore, this.#clock, this.#logger)
      : undefined;

    this.#breakers = {
      evaluate: new RouteBreaker(ROUTE_EVALUATE, resolved, localStore, sharedStore, this.#clock, this.#logger),
      events: new RouteBreaker(ROUTE_EVENTS, resolved, localStore, sharedStore, this.#clock, this.#logger),
      netintel: new RouteBreaker(ROUTE_NETINTEL, resolved, localStore, sharedStore, this.#clock, this.#logger),
    };

    if (resolved.hmacSecret !== '') {
      try {
        this.#hasher = new EntityHasher(resolved.hmacSecret, resolved.hmacKeyVersion);
      } catch (err) {
        if (!resolved.disabled) {
          throw err;
        }
      }
    }

    // Capture the API key inside a private closure out of reach of inspectors.
    const authHeader = `Bearer ${resolved.apiKey}`;
    this.#authorize = (headers: Record<string, string>): void => {
      headers.Authorization = authHeader;
    };

    // Attach cross-realm symbol hooks so adapters recognize instances and log safely across ESM/CJS boundaries.
    Object.defineProperty(this, ARGUS_CLIENT_BRAND, {
      value: true,
      enumerable: false,
      configurable: false,
      writable: false,
    });
    Object.defineProperty(this, ARGUS_CLIENT_LOG_SYMBOL, {
      value: (level: LogLevel, message: string, context?: Record<string, unknown>): void => {
        this.#logger.log(level, message, context);
      },
      enumerable: false,
      configurable: false,
      writable: false,
    });
    Object.defineProperty(this, ARGUS_CLIENT_REDACT_SYMBOL, {
      value: (text: string): string => this.#redact(text),
      enumerable: false,
      configurable: false,
      writable: false,
    });
  }

  /**
   * Returns the effective configuration after defaults and clamping, with secrets masked.
   */
  getConfig(): ResolvedConfig {
    return this.#redactedCfg;
  }

  /**
   * Number of outcome reports passed to `recordOutcomeAsync` that never reached Argus.
   * Reports rejected synchronously for a missing/invalid `decisionId`, an invalid `type`,
   * or a disabled client are not counted.
   */
  get droppedOutcomes(): number {
    return this.#droppedOutcomes;
  }

  /**
   * Exposes the internal hasher (or `undefined` for a disabled client without `hmacSecret`).
   */
  getHasher(): EntityHasher | undefined {
    return this.#hasher;
  }

  /**
   * Normalizes `raw` to strict E.164 using the configured `PhoneNormalizer`.
   * Falls back to `config.defaultCountryIso` when `countryIso` is missing or invalid.
   */
  normalizePhone(raw: string, countryIso?: string): string | undefined {
    try {
      const effectiveIso = parseCountryIso(countryIso) ?? this.#cfg.defaultCountryIso;
      const e164 = this.#normalizer.normalizePhone(raw, effectiveIso);
      if (typeof e164 !== 'string' || !isE164(e164)) {
        return undefined;
      }
      return e164;
    } catch (err) {
      this.#logger.log('error', 'argus: phone normalizer threw an error, phone signals omitted', {
        type: safeErrorType(err),
      });
      return undefined;
    }
  }

  #makeError(init: ArgusErrorInit): ArgusError {
    return new ArgusError(init, this.#redact);
  }

  /**
   * Asks Argus whether an OTP may be sent (`POST /v1/evaluate`, `otp.send`).
   * Never throws: always fails open (`allow`) on any error.
   */
  async evaluateOtpSend(input: EvaluateInput, opts?: CallOptions): Promise<Decision> {
    return this.evaluate(EventTypes.OtpSend, input, opts);
  }

  /**
   * Asks Argus whether a login attempt may proceed (`POST /v1/evaluate`, `auth.login_attempt`).
   * Never throws: always fails open (`allow`) on any error.
   */
  async evaluateLoginAttempt(input: EvaluateInput, opts?: CallOptions): Promise<Decision> {
    return this.evaluate(EventTypes.LoginAttempt, input, opts);
  }

  /**
   * Sends an event to `POST /v1/evaluate`. Never throws: on any error returns an `allow`
   * decision with `failOpen: true`, `failOpenReason`, and `error`.
   */
  async evaluate(eventType: EventType | string, input: EvaluateInput, opts?: CallOptions): Promise<Decision> {
    const op: Operation = 'evaluate';
    if (this.#cfg.disabled) {
      return makeFailOpenDecision(
        this.#makeError({ op, reason: Reasons.Disabled, code: 'DISABLED', detail: 'client is disabled' }),
      );
    }

    try {
      if (eventType !== EventTypes.OtpSend && eventType !== EventTypes.LoginAttempt) {
        return this.#skipEvaluation(
          this.#makeError({
            op,
            reason: Reasons.InvalidEventType,
            code: 'INVALID_EVENT_TYPE',
            detail: 'unsupported event type',
          }),
        );
      }

      const ip = parseCanonicalIp(input.ip);
      if (!ip) {
        return this.#skipEvaluation(
          this.#makeError({
            op,
            reason: Reasons.InvalidIp,
            code: 'INVALID_IP',
            detail: 'not a valid IPv4 or IPv6 address',
          }),
        );
      }

      const headers: Record<string, string> = {};
      const idempotencyKey = this.#sanitizeIdempotencyKey(input.idempotencyKey);
      if (idempotencyKey) {
        headers['Idempotency-Key'] = idempotencyKey;
      }

      const body = this.#buildEvaluatePayload(eventType, ip, input);
      const outcome = await this.#guarded(
        ROUTE_EVALUATE,
        {
          op,
          subject: eventType,
          method: 'POST',
          path: '/v1/evaluate',
          headers,
          body,
          timeoutMs: this.#cfg.evalTimeoutMs,
          expectedStatus: 200,
          parse: parseDecisionPayload,
        },
        opts?.signal,
      );

      if (!outcome.ok) {
        return makeFailOpenDecision(outcome.error);
      }
      if (!outcome.value.validVerdict) {
        // Unknown future verdict from an otherwise healthy server: fail open without tripping breaker.
        return this.#skipEvaluation(
          this.#makeError({
            op,
            reason: Reasons.InvalidResponse,
            code: 'INVALID_RESPONSE',
            detail: 'response does not follow the API contract',
          }),
        );
      }
      return outcome.value.decision;
    } catch (err) {
      this.#logger.log('error', 'argus: unexpected error during evaluation, failing open', {
        op,
        type: safeErrorType(err),
      });
      return makeFailOpenDecision(
        this.#makeError({
          op,
          reason: Reasons.InternalError,
          code: 'INTERNAL_ERROR',
          detail: 'unexpected internal error',
          cause: err,
        }),
      );
    }
  }

  /**
   * Reports that the user entered the correct OTP code (`otp.verify`).
   */
  async recordOtpVerify(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.recordOutcome(
      { decisionId, type: OutcomeTypes.OtpVerify, ...(opts?.occurredAt !== undefined ? { occurredAt: opts.occurredAt } : {}) },
      opts,
    );
  }

  /**
   * Reports that your gateway could not deliver the OTP (`otp.send_failed`).
   */
  async recordOtpSendFailed(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.recordOutcome(
      { decisionId, type: OutcomeTypes.OtpSendFailed, ...(opts?.occurredAt !== undefined ? { occurredAt: opts.occurredAt } : {}) },
      opts,
    );
  }

  /**
   * Reports a successful login (`auth.login_succeeded`).
   */
  async recordLoginSucceeded(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.recordOutcome(
      { decisionId, type: OutcomeTypes.LoginSucceeded, ...(opts?.occurredAt !== undefined ? { occurredAt: opts.occurredAt } : {}) },
      opts,
    );
  }

  /**
   * Reports a failed login (`auth.login_failed`).
   */
  async recordLoginFailed(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.recordOutcome(
      { decisionId, type: OutcomeTypes.LoginFailed, ...(opts?.occurredAt !== undefined ? { occurredAt: opts.occurredAt } : {}) },
      opts,
    );
  }

  /**
   * Reports analyst-confirmed fraud (`feedback.fraud_confirmed`).
   */
  async recordFraudConfirmed(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.recordOutcome(
      { decisionId, type: OutcomeTypes.FraudConfirmed, ...(opts?.occurredAt !== undefined ? { occurredAt: opts.occurredAt } : {}) },
      opts,
    );
  }

  /**
   * Reports an analyst-confirmed false positive (`feedback.false_positive`).
   */
  async recordFalsePositive(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.recordOutcome(
      { decisionId, type: OutcomeTypes.FalsePositive, ...(opts?.occurredAt !== undefined ? { occurredAt: opts.occurredAt } : {}) },
      opts,
    );
  }

  /**
   * Sends an outcome synchronously to `POST /v1/events`. Never throws.
   */
  async recordOutcome(input: OutcomeInput, opts?: CallOptions): Promise<EventOutcomeResult> {
    const op: Operation = 'events';
    if (this.#cfg.disabled) {
      return makeSkippedOutcome(
        this.#makeError({ op, reason: Reasons.Disabled, code: 'DISABLED', detail: 'client is disabled' }),
      );
    }

    try {
      const id = typeof input.decisionId === 'string' ? asciiLower(input.decisionId.trim()) : '';
      if (id === '') {
        return makeSkippedOutcome(
          this.#makeError({
            op,
            reason: Reasons.MissingDecisionId,
            code: 'INVALID_DECISION_ID',
            detail: 'decision id is missing',
          }),
        );
      }
      if (!UUID_V7_PATTERN.test(id)) {
        return this.#rejectOutcome(
          this.#makeError({
            op,
            reason: Reasons.InvalidDecisionId,
            code: 'INVALID_DECISION_ID',
            detail: 'decision id is not a UUID version 7',
          }),
        );
      }
      if (!VALID_OUTCOMES.has(input.type)) {
        return this.#rejectOutcome(
          this.#makeError({
            op,
            reason: Reasons.InvalidEventType,
            code: 'INVALID_EVENT_TYPE',
            detail: 'unsupported event type',
          }),
        );
      }

      const outcome = await this.#guarded(
        ROUTE_EVENTS,
        {
          op,
          subject: input.type,
          method: 'POST',
          path: '/v1/events',
          body: {
            decision_id: id,
            event_type: input.type,
            occurred_at: formatWireTime(input.occurredAt, this.#clock.now()),
          },
          timeoutMs: this.#cfg.eventsTimeoutMs,
          expectedStatus: 202,
          parse: (raw: unknown): { accepted: boolean; deduplicated: boolean } | undefined => {
            if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
              return undefined;
            }
            const obj = raw as Record<string, unknown>;
            if (typeof obj.accepted !== 'boolean') {
              return undefined;
            }
            return {
              accepted: obj.accepted,
              deduplicated: obj.deduplicated === true,
            };
          },
        },
        opts?.signal,
      );

      if (!outcome.ok) {
        return {
          accepted: false,
          deduplicated: false,
          skipped: outcome.error.reason === Reasons.BreakerOpen,
          reason: outcome.error.reason,
          error: outcome.error,
        };
      }

      return {
        accepted: outcome.value.accepted,
        deduplicated: outcome.value.deduplicated,
        skipped: false,
      };
    } catch (err) {
      this.#logger.log('error', 'argus: unexpected error recording outcome', {
        op,
        type: safeErrorType(err),
      });
      const error = this.#makeError({
        op,
        reason: Reasons.InternalError,
        code: 'INTERNAL_ERROR',
        detail: 'unexpected internal error',
        cause: err,
      });
      return {
        accepted: false,
        deduplicated: false,
        skipped: false,
        reason: error.reason,
        error,
      };
    }
  }

  /**
   * Queues an outcome report for background delivery off the request path.
   *
   * Bounded by `config.maxAsyncOutcomes` (default 256) with bounded concurrent HTTP
   * deliveries (max 16). Retries once after 250ms on transport error while the `events`
   * circuit breaker is closed. Returns `true` if queued, `false` if skipped or dropped
   * (disabled, blank/invalid `decisionId`, invalid `type`, shut down, or queue full).
   */
  recordOutcomeAsync(input: OutcomeInput): boolean {
    if (this.#cfg.disabled) {
      return false;
    }

    try {
      const id = typeof input.decisionId === 'string' ? asciiLower(input.decisionId.trim()) : '';
      if (id === '') {
        return false;
      }
      if (!UUID_V7_PATTERN.test(id)) {
        this.#logger.log('warn', 'argus: outcome not sent', {
          op: 'events',
          reason: Reasons.InvalidDecisionId,
          error: 'decision id is not a UUID version 7',
        });
        return false;
      }
      if (!VALID_OUTCOMES.has(input.type)) {
        this.#logger.log('warn', 'argus: outcome not sent', {
          op: 'events',
          reason: Reasons.InvalidEventType,
          error: 'unsupported event type',
        });
        return false;
      }

      const captured: OutcomeInput = {
        decisionId: id,
        type: input.type,
        occurredAt: input.occurredAt ?? this.#clock.now(),
      };

      if (this.#closing) {
        this.#dropOutcome(captured, 'shut_down');
        return false;
      }

      if (this.#pendingAsyncCount >= this.#cfg.maxAsyncOutcomes) {
        this.#dropOutcome(captured, 'queue_full', { limit: this.#cfg.maxAsyncOutcomes });
        return false;
      }

      this.#pendingAsyncCount += 1;
      this.#asyncQueue.push({ input: captured, retried: false });
      this.#pumpAsyncQueue();

      return true;
    } catch (err) {
      this.#logger.log('error', 'argus: unexpected error queuing async outcome', {
        op: 'events',
        type: safeErrorType(err),
      });
      return false;
    }
  }

  /**
   * Stops accepting new asynchronous outcome reports and waits for in-flight reports
   * to complete, up to `timeoutMs` (or indefinitely when omitted).
   *
   * Returns `true` if all remaining outcomes drained before the deadline, `false` if
   * the wait timed out. When a timed-out `shutdown(timeoutMs)` is the only active drain,
   * undelivered queued items are discarded (counted in {@link droppedOutcomes}) and
   * pending retry timers are unref'd so the process can exit cleanly; a subsequent
   * `shutdown()` returns `true` once already-started HTTP requests finish.
   */
  async shutdown(timeoutMs?: number): Promise<boolean> {
    this.#closing = true;
    this.#draining += 1;
    for (const timer of this.#retryTimers) {
      timer.ref?.();
    }

    let onDrained: (() => void) | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;

    try {
      if (this.#pendingAsyncCount === 0) {
        return true;
      }

      const drainPromise = new Promise<boolean>((resolve) => {
        if (this.#pendingAsyncCount === 0) {
          resolve(true);
          return;
        }
        onDrained = (): void => {
          resolve(true);
        };
        this.#drainWaiters.add(onDrained);
      });

      if (timeoutMs === undefined || !Number.isFinite(timeoutMs) || timeoutMs < 0) {
        return await drainPromise;
      }

      const timeoutPromise = new Promise<boolean>((resolve) => {
        timer = setTimeout(() => {
          timedOut = true;
          resolve(false);
        }, timeoutMs);
      });

      return await Promise.race([drainPromise, timeoutPromise]);
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      if (onDrained !== undefined) {
        this.#drainWaiters.delete(onDrained);
      }
      this.#draining = Math.max(0, this.#draining - 1);
      if (this.#draining === 0) {
        for (const retryTimer of this.#retryTimers) {
          retryTimer.unref?.();
        }
        if (timedOut) {
          // Only the (at most 16) requests already on the wire may outlive a timed-out shutdown.
          for (const item of this.#asyncQueue.splice(0)) {
            this.#dropOutcome(item.input, 'shut_down');
            this.#finishPendingOutcome();
          }
        }
      }
    }
  }

  /**
   * Fetches IP intelligence from `GET /v1/netintel/{ip}` using the `netintel` circuit breaker.
   * Throws `ArgusError` on invalid IP, disabled client, open breaker, or API/transport error.
   */
  async netIntel(ip: string, opts?: CallOptions): Promise<NetIntel> {
    const op: Operation = 'netintel';
    if (this.#cfg.disabled) {
      throw this.#makeError({ op, reason: Reasons.Disabled, code: 'DISABLED', detail: 'client is disabled' });
    }
    const addr = parseCanonicalIp(ip);
    if (!addr) {
      throw this.#makeError({
        op,
        reason: Reasons.InvalidIp,
        code: 'INVALID_IP',
        detail: 'not a valid IPv4 or IPv6 address',
      });
    }

    // Address is inserted verbatim: Argus reads the raw path segment without decoding IPv6 colons.
    const outcome = await this.#guarded(
      ROUTE_NETINTEL,
      {
        op,
        method: 'GET',
        path: `/v1/netintel/${addr}`,
        timeoutMs: this.#cfg.netIntelTimeoutMs,
        expectedStatus: 200,
        parse: parseNetIntelPayload,
      },
      opts?.signal,
    );
    if (!outcome.ok) {
      throw outcome.error;
    }
    return outcome.value;
  }

  /**
   * Fetches public geolocation from `GET /lookup/{ip}`.
   *
   * Never sends an API key and NEVER consults or opens any circuit breaker.
   * Throws `ArgusError` on invalid IP, disabled client, not found (`code: 'NOT_FOUND'`),
   * private address (HTTP 400), or transport error.
   */
  async lookup(ip: string, opts?: LookupOptions): Promise<LookupResult> {
    const op: Operation = 'lookup';
    if (this.#cfg.disabled) {
      throw this.#makeError({ op, reason: Reasons.Disabled, code: 'DISABLED', detail: 'client is disabled' });
    }
    const addr = parseCanonicalIp(ip);
    if (!addr) {
      throw this.#makeError({
        op,
        reason: Reasons.InvalidIp,
        code: 'INVALID_IP',
        detail: 'not a valid IPv4 or IPv6 address',
      });
    }

    const params = new URLSearchParams();
    if (opts?.extended) {
      params.set('extended', '1');
    }
    if (typeof opts?.locale === 'string' && opts.locale !== '') {
      params.set('locale', opts.locale);
    }
    const query = params.toString();
    const path = query ? `/lookup/${addr}?${query}` : `/lookup/${addr}`;

    const result = await this.#exchange(
      {
        op,
        method: 'GET',
        path,
        timeoutMs: this.#cfg.netIntelTimeoutMs,
        expectedStatus: 200,
        parse: parseLookupPayload,
      },
      opts?.signal,
    );

    if (!result.ok) {
      let failure = result.error;
      if (failure.statusCode === 404) {
        failure = this.#makeError({
          op,
          reason: failure.reason,
          code: 'NOT_FOUND',
          statusCode: 404,
          ...(failure.problem !== undefined ? { problem: failure.problem } : {}),
          detail: failure.detail || 'address not found',
        });
      }
      this.#logger.log('debug', 'argus: lookup failed', {
        reason: failure.reason,
        error: failure.detail,
      });
      throw failure;
    }
    return result.value;
  }

  toJSON(): Record<string, unknown> {
    return {
      version: VERSION,
      config: this.#redactedCfg,
      droppedOutcomes: this.#droppedOutcomes,
    };
  }

  [Symbol.for('nodejs.util.inspect.custom')](): Record<string, unknown> {
    return this.toJSON();
  }

  #pumpAsyncQueue(): void {
    while (this.#activeAsyncWorkers < MAX_CONCURRENT_ASYNC_OUTCOMES && this.#asyncQueue.length > 0) {
      const next = this.#asyncQueue.shift()!;
      this.#activeAsyncWorkers += 1;
      void this.#runAsyncWorker(next);
    }
  }

  #finishPendingOutcome(): void {
    this.#pendingAsyncCount = Math.max(0, this.#pendingAsyncCount - 1);
    if (this.#pendingAsyncCount === 0 && this.#drainWaiters.size > 0) {
      for (const notify of this.#drainWaiters) {
        notify();
      }
      this.#drainWaiters.clear();
    }
  }

  #scheduleOutcomeRetry(input: OutcomeInput): void {
    const timer = setTimeout(() => {
      this.#retryTimers.delete(timer);
      this.#asyncQueue.unshift({ input, retried: true });
      this.#pumpAsyncQueue();
    }, OUTCOME_RETRY_DELAY_MS);
    this.#retryTimers.add(timer);
    if (this.#draining === 0) {
      timer.unref?.();
    }
  }

  async #runAsyncWorker(item: PendingAsyncOutcome): Promise<void> {
    let rescheduledForRetry = false;
    try {
      const result = await this.recordOutcome(item.input);
      if (
        !item.retried &&
        result.reason === Reasons.TransportError &&
        this.#breakers[ROUTE_EVENTS].isClosedLocally()
      ) {
        rescheduledForRetry = true;
        this.#scheduleOutcomeRetry(item.input);
        return;
      }
      if (!result.error || result.reason === Reasons.MissingDecisionId) {
        return;
      }
      const finalReason =
        item.retried && result.reason === Reasons.BreakerOpen
          ? Reasons.TransportError
          : (result.reason ?? Reasons.InternalError);
      this.#dropOutcome(item.input, finalReason);
    } catch (err) {
      this.#logger.log('error', 'argus: unexpected error delivering async outcome', {
        op: 'events',
        type: safeErrorType(err),
      });
      this.#dropOutcome(item.input, Reasons.InternalError);
    } finally {
      this.#activeAsyncWorkers = Math.max(0, this.#activeAsyncWorkers - 1);
      if (!rescheduledForRetry) {
        this.#finishPendingOutcome();
      }
      this.#pumpAsyncQueue();
    }
  }

  /**
   * Serialized rate-limited drop accounting: logs BEFORE incrementing `droppedOutcomes`,
   * guaranteeing that any observer seeing an updated counter also sees the completed log.
   */
  #dropOutcome(input: OutcomeInput, reason: string, extra?: Record<string, unknown>): void {
    if (typeof input.decisionId !== 'string' || input.decisionId.trim() === '') {
      return;
    }
    const nextTotal = this.#droppedOutcomes + 1;
    const rate = this.#dropLog.allow(this.#clock.now());
    if (rate.allowed) {
      this.#logger.log('warn', 'argus: outcome report lost, dropping it', {
        event_type: input.type,
        reason,
        dropped_total: nextTotal,
        suppressed: rate.suppressed,
        ...(extra ?? {}),
      });
    }
    this.#droppedOutcomes = nextTotal;
  }

  #skipEvaluation(error: ArgusError): Decision {
    this.#logger.log('warn', 'argus: evaluation failed open', {
      op: error.op,
      reason: error.reason,
      error: error.detail,
    });
    return makeFailOpenDecision(error);
  }

  #rejectOutcome(error: ArgusError): EventOutcomeResult {
    this.#logger.log('warn', 'argus: outcome not sent', {
      op: error.op,
      reason: error.reason,
      error: error.detail,
    });
    return makeSkippedOutcome(error);
  }

  #sanitizeIdempotencyKey(raw: string | undefined): string {
    const trimmed = typeof raw === 'string' ? raw.trim() : '';
    if (trimmed === '') {
      return '';
    }
    const prefix = this.#cfg.idempotencyKeyPrefix;
    const key = prefix + trimmed;
    if (Buffer.byteLength(key, 'utf8') > MAX_TOKEN_BYTES || !HEADER_SAFE_ASCII_PATTERN.test(key)) {
      return prefix + sha256Hex(key);
    }
    return key;
  }

  #buildEvaluatePayload(eventType: EventType, ip: string, input: EvaluateInput): Record<string, unknown> {
    const entities: Record<string, string> = {};
    const attributes: Record<string, unknown> = {};
    const signals: Record<string, unknown> = {};

    const rawPhone = typeof input.phone === 'string' ? input.phone : '';
    if (rawPhone.trim() !== '') {
      const e164 = this.normalizePhone(rawPhone, input.phoneCountryIso);
      if (e164) {
        if (this.#hasher) {
          entities.phone_hash = this.#hasher.hashPhone(e164);
        }
        const prefix = safePhonePrefix(e164, this.#cfg.phonePrefixDigits);
        if (prefix) {
          attributes.phone_prefix = prefix;
        }
        // Number-derived country ALWAYS wins over caller-supplied phoneCountryIso.
        const derivedIso = countryIsoFromPhonePrefix(e164);
        if (derivedIso) {
          attributes.phone_country_iso = derivedIso;
        }
      } else {
        const rate = this.#phoneLog.allow(this.#clock.now());
        if (rate.allowed) {
          this.#logger.log(
            'warn',
            'argus: phone number could not be normalized, phone signals omitted; ' +
              'pass the E.164 number you send the code to, or set phoneCountryIso or config.defaultCountryIso',
            { event_type: eventType, suppressed: rate.suppressed },
          );
        }
      }
    }

    if (!attributes.phone_country_iso) {
      const fallbackIso = parseCountryIso(input.phoneCountryIso);
      if (fallbackIso) {
        attributes.phone_country_iso = fallbackIso;
      }
    }

    // Strictly opt-in marketCountryIso: never derived from defaultCountryIso or phone.
    if (typeof input.marketCountryIso === 'string' && input.marketCountryIso.trim() !== '') {
      const marketIso = parseCountryIso(input.marketCountryIso);
      if (marketIso) {
        attributes.market_country_iso = marketIso;
      } else {
        const rate = this.#marketCountryLog.allow(this.#clock.now());
        if (rate.allowed) {
          this.#logger.log(
            'warn',
            'argus: invalid marketCountryIso ignored; expected two-letter ASCII ISO 3166-1 alpha-2 code',
            { event_type: eventType, suppressed: rate.suppressed },
          );
        }
      }
    }

    if (this.#hasher && typeof input.accountId === 'string' && canonicalAccount(input.accountId) !== '') {
      entities.account_hash = this.#hasher.hashAccount(input.accountId);
    }
    if (this.#hasher && typeof input.deviceId === 'string' && canonicalDevice(input.deviceId) !== '') {
      entities.device_hash = this.#hasher.hashDevice(input.deviceId);
    }

    if (typeof input.channel === 'string' && input.channel.trim() !== '') {
      const channel = sanitizeChannel(input.channel);
      if (channel) {
        attributes.channel = channel;
      } else {
        const rate = this.#channelLog.allow(this.#clock.now());
        if (rate.allowed) {
          this.#logger.log(
            'warn',
            'argus: invalid channel ignored; expected slug matching ^[a-z][a-z0-9_-]{1,31}$',
            { event_type: eventType, suppressed: rate.suppressed },
          );
        }
      }
    }

    if (input.context !== undefined) {
      const sanitized = sanitizeContext(input.context);
      if (sanitized.clean) {
        attributes.context = sanitized.clean;
      }
      if (sanitized.isMap || sanitized.dropped > 0) {
        const rate = this.#contextLog.allow(this.#clock.now());
        if (rate.allowed) {
          this.#logger.log(
            'warn',
            sanitized.isMap
              ? 'argus: context must be a plain object, not a Map; omitted'
              : 'argus: invalid or sensitive context entries omitted',
            { event_type: eventType, dropped: sanitized.dropped, suppressed: rate.suppressed },
          );
        }
      }
    }

    const ja4 = sanitizeJa4(input.ja4);
    if (ja4) {
      signals.ja4 = ja4;
    }

    const attestation = sanitizeAttestation(input.attestation);
    if (attestation) {
      signals.attestation = attestation;
    }

    const payload: Record<string, unknown> = {
      event_id: sanitizeEventId(input.eventId),
      event_type: eventType,
      occurred_at: formatWireTime(input.occurredAt, this.#clock.now()),
      ip,
    };

    if (Object.keys(entities).length > 0) {
      payload.entities = entities;
    }
    if (Object.keys(attributes).length > 0) {
      payload.attributes = attributes;
    }
    if (Object.keys(signals).length > 0) {
      payload.signals = signals;
    }
    return payload;
  }

  async #guarded<T>(
    route: BreakerRoute,
    call: HttpCall<T>,
    callerSignal?: AbortSignal,
  ): Promise<{ ok: true; value: T } | { ok: false; error: ArgusError }> {
    const startedMs = performance.now();
    const deadlineMs = startedMs + call.timeoutMs;
    const storeWaitMs = Math.min(BREAKER_STORE_TIMEOUT_MS, Math.max(1, Math.floor(call.timeoutMs / 4)));
    const permit = await this.#breakers[route].admit(storeWaitMs, callerSignal, deadlineMs);
    if (!permit) {
      return {
        ok: false,
        error: this.#makeError({
          op: call.op,
          reason: Reasons.BreakerOpen,
          code: 'BREAKER_OPEN',
          detail: 'circuit breaker is open',
        }),
      };
    }

    try {
      const headers: Record<string, string> = { ...(call.headers ?? {}) };
      this.#authorize(headers);

      const remainingMs = Math.max(0, Math.floor(deadlineMs - performance.now()));

      const result = await this.#exchange(
        {
          ...call,
          headers,
          timeoutMs: remainingMs,
        },
        callerSignal,
      );

      if (result.ok) {
        await permit.succeeded();
        return result;
      }

      const failure = result.error;
      const logContext: Record<string, unknown> = {
        op: call.op,
        reason: failure.reason,
        ...(call.subject ? { event_type: call.subject } : {}),
        ...(failure.statusCode !== 0 ? { status: failure.statusCode } : {}),
        ...(failure.detail ? { error: failure.detail } : {}),
      };

      const status = failure.statusCode;
      if (failure.reason === Reasons.Canceled) {
        const isDeadline = failure.cause instanceof CallerAbortError && failure.cause.isTimeout;
        this.#logger.log(
          isDeadline ? 'warn' : 'debug',
          'argus: call ended by the caller signal, failing open',
          logContext,
        );
      } else if (status === 401 || status === 403 || status === 404) {
        const opened = await permit.rejected();
        if (opened) {
          logContext.open_for_ms = this.#cfg.breakerOpenDurationMs;
        }
        this.#logger.log(
          'error',
          'argus: MISCONFIGURATION, Argus rejected the API key or the baseUrl is wrong; every call fails open until this is fixed',
          logContext,
        );
      } else if (status === 429) {
        const retryAfterMs = result.retryAfterMs ?? MIN_BREAKER_OPEN_DURATION_MS;
        await permit.open(retryAfterMs, 0);
        logContext.open_for_ms = retryAfterMs;
        this.#logger.log('warn', 'argus: rate limited, failing open', logContext);
      } else if (status >= 400 && status < 500) {
        await permit.succeeded();
        const message = problemHas(failure.problem, 'occurred_at', 'out_of_range')
          ? 'argus: request rejected because the clock of this host is off; synchronize it (NTP) and run argus-doctor'
          : 'argus: request rejected, failing open';
        this.#logger.log('error', message, logContext);
      } else {
        await permit.failed();
        this.#logger.log('warn', 'argus: no usable answer, failing open', logContext);
      }

      return { ok: false, error: failure };
    } finally {
      permit.release();
    }
  }

  async #exchange<T>(
    call: HttpCall<T>,
    callerSignal?: AbortSignal,
  ): Promise<{ ok: true; value: T } | { ok: false; error: ArgusError; retryAfterMs?: number }> {
    const startedMs = Date.now();

    if (callerSignal?.aborted) {
      const abortErr = new CallerAbortError(callerSignal.reason, this.#redact);
      return {
        ok: false,
        error: this.#makeError({
          op: call.op,
          reason: Reasons.Canceled,
          code: 'CANCELED',
          detail: this.#logger.redact(abortErr.message),
          cause: abortErr,
        }),
      };
    }

    if (call.timeoutMs <= 0) {
      const timeoutErr = new HardTimeoutError();
      return {
        ok: false,
        error: this.#makeError({
          op: call.op,
          reason: Reasons.TransportError,
          code: 'TRANSPORT_ERROR',
          detail: timeoutErr.message,
          cause: timeoutErr,
        }),
      };
    }

    const reqController = new AbortController();
    const headers: Record<string, string> = {
      Accept: 'application/json',
      'User-Agent': USER_AGENT,
      ...(call.headers ?? {}),
    };
    let encodedBody: string | undefined;
    if (call.body !== undefined) {
      encodedBody = JSON.stringify(call.body);
      headers['Content-Type'] = 'application/json';
    }

    const url = `${this.#cfg.baseUrl}${call.path}`;
    const init: RequestInit = {
      method: call.method,
      headers,
      redirect: 'error',
      signal: reqController.signal,
      ...(encodedBody !== undefined ? { body: encodedBody } : {}),
    };

    let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
    let onCallerAbort: (() => void) | undefined;

    const raceControlPromise = new Promise<never>((_, reject) => {
      deadlineTimer = setTimeout(() => {
        const timeoutErr = new HardTimeoutError();
        reqController.abort(timeoutErr);
        reject(timeoutErr);
      }, call.timeoutMs);

      if (callerSignal) {
        onCallerAbort = () => {
          const abortErr = new CallerAbortError(callerSignal.reason, this.#redact);
          reqController.abort(abortErr);
          reject(abortErr);
        };
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
    });

    const fetchAndReadPromise = (async (): Promise<{
      status: number;
      headers: Headers;
      text: string;
    }> => {
      const response = await this.#fetch(url, init);
      if (reqController.signal.aborted) {
        cancelSafely(response.body);
        throw abortReason(reqController.signal);
      }
      const text = await readBoundedText(response, MAX_RESPONSE_BYTES, reqController.signal);
      return { status: response.status, headers: response.headers, text };
    })();

    // Prevent unhandled rejections if the fetch/read settles after the deadline race wins.
    fetchAndReadPromise.catch(() => {});

    let responseData: { status: number; headers: Headers; text: string };
    try {
      responseData = await Promise.race([fetchAndReadPromise, raceControlPromise]);
    } catch (err) {
      const elapsedMs = Date.now() - startedMs;

      if (err instanceof ResponseTooLargeError) {
        return {
          ok: false,
          error: this.#makeError({
            op: call.op,
            reason: Reasons.InvalidResponse,
            code: 'INVALID_RESPONSE',
            detail: err.message,
            cause: err,
          }),
        };
      }

      const isCallerAbort = err instanceof CallerAbortError || callerSignal?.aborted === true;
      if (isCallerAbort) {
        const abortErr =
          err instanceof CallerAbortError ? err : new CallerAbortError(callerSignal?.reason, this.#redact);
        // Parity across PanoptID SDKs: a caller timeout that still gave Argus >= half its budget counts as transport_error.
        const countAsTransport = abortErr.isTimeout && elapsedMs >= call.timeoutMs / 2;
        return {
          ok: false,
          error: this.#makeError({
            op: call.op,
            reason: countAsTransport ? Reasons.TransportError : Reasons.Canceled,
            code: countAsTransport ? 'TRANSPORT_ERROR' : 'CANCELED',
            detail: this.#logger.redact(abortErr.message),
            cause: abortErr,
          }),
        };
      }

      let rawDetail: unknown;
      try {
        rawDetail = err instanceof Error ? err.message : err;
      } catch {
        rawDetail = '[unserializable error]';
      }
      const detail = isRedirectRejection(err)
        ? 'redirect refused; check baseUrl'
        : this.#logger.redact(rawDetail as string);

      return {
        ok: false,
        error: this.#makeError({
          op: call.op,
          reason: Reasons.TransportError,
          code: 'TRANSPORT_ERROR',
          detail,
          cause: err,
        }),
      };
    } finally {
      if (deadlineTimer !== undefined) {
        clearTimeout(deadlineTimer);
      }
      if (callerSignal && onCallerAbort) {
        callerSignal.removeEventListener('abort', onCallerAbort);
      }
    }

    const { status, headers: respHeaders, text } = responseData;
    if (status === call.expectedStatus) {
      let decoded: unknown;
      try {
        decoded = JSON.parse(text);
      } catch {
        return {
          ok: false,
          error: this.#makeError({
            op: call.op,
            reason: Reasons.InvalidResponse,
            code: 'INVALID_RESPONSE',
            statusCode: status,
            detail: 'response does not follow the API contract',
          }),
        };
      }

      const parsed = call.parse(decoded);
      if (parsed === undefined) {
        return {
          ok: false,
          error: this.#makeError({
            op: call.op,
            reason: Reasons.InvalidResponse,
            code: 'INVALID_RESPONSE',
            statusCode: status,
            detail: 'response does not follow the API contract',
          }),
        };
      }
      return { ok: true, value: parsed };
    }

    let reason: Reason = `http_${status}`;
    let code: ArgusErrorCode = 'HTTP_ERROR';
    let retryAfterMs: number | undefined;
    if (status === 429) {
      reason = Reasons.RateLimited;
      code = 'RATE_LIMITED';
      retryAfterMs = parseRetryAfterMs(
        respHeaders.get('retry-after'),
        this.#clock.now(),
        this.#cfg.breakerMaxRetryAfterMs,
      );
    }

    let problem: Problem | undefined;
    let detail = '';
    if (text) {
      try {
        const decoded: unknown = JSON.parse(text);
        const parsedProblem = parseProblem(decoded);
        if (parsedProblem) {
          problem = redactProblem(parsedProblem, this.#redact);
          detail = this.#logger.redact(describeProblem(problem));
        }
      } catch {
        // Non-JSON error bodies are intentionally never logged or stored.
      }
    }
    if (!detail && status >= 300 && status < 400) {
      detail = 'redirect refused; check baseUrl';
    }

    return {
      ok: false,
      error: this.#makeError({
        op: call.op,
        reason,
        code,
        statusCode: status,
        ...(problem !== undefined ? { problem } : {}),
        detail,
      }),
      ...(retryAfterMs !== undefined ? { retryAfterMs } : {}),
    };
  }
}

/**
 * Type guard recognizing an `ArgusClient` instance across ESM/CJS dual-package boundaries.
 */
export function isArgusClient(value: unknown): value is ArgusClient {
  return (
    value instanceof ArgusClient ||
    (typeof value === 'object' &&
      value !== null &&
      (value as Record<PropertyKey, unknown>)[ARGUS_CLIENT_BRAND] === true)
  );
}
