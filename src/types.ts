import type { BreakerStore } from './breaker.js';
import type { ArgusError, Reason } from './errors.js';
import type { PhoneNormalizer } from './phone/normalizer.js';
import type { ArgusLogger } from './redact.js';

export type EventType = 'otp.send' | 'auth.login_attempt';

export const EventTypes = {
  OtpSend: 'otp.send',
  LoginAttempt: 'auth.login_attempt',
} as const satisfies Record<string, EventType>;

export type Action = 'allow' | 'challenge' | 'block';

export const Actions = {
  Allow: 'allow',
  Challenge: 'challenge',
  Block: 'block',
} as const satisfies Record<string, Action>;

export type KnownChannel =
  | 'sms'
  | 'whatsapp'
  | 'telegram'
  | 'viber'
  | 'voice'
  | 'flashcall'
  | 'push'
  | 'rcs'
  | 'email'
  | 'line'
  | 'zalo'
  | 'wechat'
  | 'kakaotalk';

export type Channel = KnownChannel | (string & {});

export const Channels = {
  Sms: 'sms',
  WhatsApp: 'whatsapp',
  Telegram: 'telegram',
  Viber: 'viber',
  Voice: 'voice',
  FlashCall: 'flashcall',
  Push: 'push',
  Rcs: 'rcs',
  Email: 'email',
  Line: 'line',
  Zalo: 'zalo',
  WeChat: 'wechat',
  KakaoTalk: 'kakaotalk',
} as const satisfies Record<string, KnownChannel>;

export type AttestationStatus = 'pass' | 'fail' | 'none';
export type AttestationProvider = 'app_attest' | 'play_integrity' | 'firebase_app_check' | 'custom';

export interface Attestation {
  readonly status?: AttestationStatus | string;
  readonly provider?: AttestationProvider | string;
  readonly verifiedAt?: Date | number;
}

export interface EvaluateInput {
  /** End user's IPv4 or IPv6 address, without a port. */
  readonly ip: string;
  /** Phone number the OTP goes to; normalized and hashed locally, never sent in clear. */
  readonly phone?: string;
  /** Optional ISO 3166-1 alpha-2 country hint for reading `phone` in national format. */
  readonly phoneCountryIso?: string;
  /**
   * Optional ISO 3166-1 alpha-2 country of the business market/flow (e.g. `"ID"`, `"KZ"`).
   * Strictly opt-in and never derived from `defaultCountryIso` or `phone`.
   * Requires Argus engine `>= v3.1.0`.
   */
  readonly marketCountryIso?: string;
  /** Account identifier or login; hashed locally and never sent in clear. */
  readonly accountId?: string;
  /** App installation or device identifier; hashed locally and never sent in clear. */
  readonly deviceId?: string;
  /**
   * OTP delivery channel: one of the well-known `Channels` (e.g. `'sms'`, `'whatsapp'`,
   * `'telegram'`, `'viber'`, `'flashcall'`) or any custom lowercase channel slug matching
   * `^[a-z][a-z0-9_-]{1,31}$` (2–32 chars). Surrounding whitespace is trimmed and ASCII
   * uppercase letters are normalized to lowercase; invalid values are omitted fail-open.
   * Non-legacy channels (other than `sms`, `whatsapp`, `voice`, `email`) require Argus
   * engine `>= v3.1.1` (older engines return HTTP `422` and fail open with `http_422`).
   */
  readonly channel?: Channel;
  /**
   * Optional universal lowercase key/value dimensions (`attributes.context`, max 16 pairs;
   * for example `brand`, `locale`, `flow`, or `platform`). Keys and values are ASCII-trimmed
   * and ASCII-lowercased locally; invalid or sensitive/PII entries are omitted without failing
   * the evaluation or logging key names. Requires Argus engine `>= v3.2.0`.
   */
  readonly context?: Readonly<Record<string, string>>;
  /** TLS JA4 fingerprint computed by your edge proxy. */
  readonly ja4?: string;
  readonly attestation?: Attestation;
  /** Correlation ID sent as-is (do not put PII in it). Generated when omitted. */
  readonly eventId?: string;
  /** Retry deduplication key sent as `Idempotency-Key` (do not put PII in it). */
  readonly idempotencyKey?: string;
  /** Event timestamp (Date or Unix epoch ms); defaults to now. */
  readonly occurredAt?: Date | number;
}

export interface MatchedRule {
  readonly ruleId: string;
  readonly action: Action;
  readonly reasonCode: string;
}

export interface Shadow {
  readonly decision?: Action;
  readonly matchedRules: readonly MatchedRule[];
}

export interface Enrichment {
  readonly ipCountryIso?: string;
  readonly asn?: number;
  readonly netType?: string;
  readonly isTor?: boolean;
}

export interface Decision {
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

  isAllowed(): boolean;
  isChallenged(): boolean;
  isBlocked(): boolean;
}

export type OutcomeType =
  | 'otp.verify'
  | 'otp.send_failed'
  | 'auth.login_succeeded'
  | 'auth.login_failed'
  | 'feedback.fraud_confirmed'
  | 'feedback.false_positive';

export const OutcomeTypes = {
  OtpVerify: 'otp.verify',
  OtpSendFailed: 'otp.send_failed',
  LoginSucceeded: 'auth.login_succeeded',
  LoginFailed: 'auth.login_failed',
  FraudConfirmed: 'feedback.fraud_confirmed',
  FalsePositive: 'feedback.false_positive',
} as const satisfies Record<string, OutcomeType>;

export interface OutcomeInput {
  /** `decision.decisionId` from `evaluate*`. Blank IDs (from fail-open decisions) are skipped. */
  readonly decisionId: string;
  readonly type: OutcomeType;
  /** Outcome timestamp (Date or Unix epoch ms); defaults to now. */
  readonly occurredAt?: Date | number;
}

export interface EventOutcomeResult {
  readonly accepted: boolean;
  readonly deduplicated: boolean;
  readonly skipped: boolean;
  readonly reason?: Reason;
  readonly error?: ArgusError;
}

export interface NetIntelGeo {
  readonly countryIso?: string;
  readonly city?: string;
  readonly latitude?: number;
  readonly longitude?: number;
}

export interface NetIntelNetwork {
  readonly asn: number;
  readonly organization?: string;
  readonly registeredCountry?: string;
}

export interface NetIntelNetType {
  readonly kind: string;
  readonly isTor: boolean;
  readonly isCloud: boolean;
  readonly cloudProvider: string;
  readonly peeringType: string;
}

export interface NetIntel {
  readonly ip: string;
  readonly geo?: NetIntelGeo;
  readonly network?: NetIntelNetwork;
  readonly netType?: NetIntelNetType;
  readonly degradedSignals: readonly string[];
}

export interface LookupCountry {
  readonly isoCode: string;
  readonly name?: string;
}

export interface LookupContinent {
  readonly code: string;
  readonly name?: string;
}

export interface LookupCity {
  readonly name: string;
}

export interface LookupSubdivision {
  readonly isoCode?: string;
  readonly name?: string;
}

export interface LookupPostal {
  readonly code: string;
}

export interface LookupLocation {
  readonly latitude: number;
  readonly longitude: number;
  readonly accuracyRadiusKm?: number;
  readonly timeZone?: string;
}

export interface LookupNetwork {
  readonly asn: number;
  readonly asName?: string;
  readonly asCountry?: string;
  readonly routed: boolean;
}

export interface LookupResult {
  readonly ip: string;
  readonly country?: LookupCountry;
  readonly continent?: LookupContinent;
  readonly city?: LookupCity;
  readonly subdivisions?: readonly LookupSubdivision[];
  readonly postal?: LookupPostal;
  readonly location?: LookupLocation;
  readonly network?: LookupNetwork;
  readonly extended?: Readonly<Record<string, unknown>>;
}

export interface CallOptions {
  readonly signal?: AbortSignal;
}

export interface OutcomeCallOptions extends CallOptions {
  readonly occurredAt?: Date | number;
}

export interface LookupOptions extends CallOptions {
  /** Locale for country and continent names (e.g. `en`, `de`, `es`, `fr`, `ja`, `pt-BR`, `ru`, `zh-CN`). */
  readonly locale?: string;
  /** When true, includes the full served record in `extended`. */
  readonly extended?: boolean;
}

export interface Clock {
  /** Returns current Unix epoch time in milliseconds. */
  now(): number;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface ArgusClientOptions {
  /** Custom `fetch` implementation; defaults to `globalThis.fetch`. */
  readonly fetch?: FetchLike;
  /** Structured logger sink. Secrets and phone-like values are always redacted. */
  readonly logger?: ArgusLogger;
  /** Optional shared async breaker store for a shared cache (e.g. distributed KV store). */
  readonly breakerStore?: BreakerStore;
  /** Custom phone normalizer; defaults to `DefaultPhoneNormalizer`. */
  readonly phoneNormalizer?: PhoneNormalizer;
  /** Custom clock (primarily for deterministic tests). */
  readonly clock?: Clock;
}
