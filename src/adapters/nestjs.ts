import { ArgusClient, isArgusClient } from '../client.js';
import type { ArgusConfig, ResolvedConfig } from '../config.js';
import type {
  ArgusClientOptions,
  CallOptions,
  Decision,
  EvaluateInput,
  EventOutcomeResult,
  EventType,
  LookupOptions,
  LookupResult,
  NetIntel,
  OutcomeCallOptions,
  OutcomeInput,
} from '../types.js';

/**
 * Dependency injection token for providing `ArgusClient` or `ArgusService` in NestJS modules.
 */
export const ARGUS_CLIENT_TOKEN = Symbol.for('PANOPTID_ARGUS_CLIENT');

/**
 * Dependency injection token for providing `ArgusConfig` in NestJS modules.
 */
export const ARGUS_CONFIG_TOKEN = Symbol.for('PANOPTID_ARGUS_CONFIG');

/**
 * Structural equivalent of NestJS `OnModuleDestroy`, requiring zero `@nestjs/common` runtime dependency.
 */
export interface OnModuleDestroyLike {
  onModuleDestroy(): Promise<void> | void;
}

export interface ArgusServiceOptions extends ArgusClientOptions {
  /** Maximum time in ms to wait for pending async outcomes during `onModuleDestroy()`. Default: 5000. */
  readonly shutdownTimeoutMs?: number;
}

/**
 * Zero-dependency NestJS-compatible service wrapping `ArgusClient`.
 * Implements `onModuleDestroy()` to gracefully drain pending async outcomes via `client.shutdown()`.
 */
export class ArgusService implements OnModuleDestroyLike {
  readonly client: ArgusClient;
  readonly #shutdownTimeoutMs: number;

  constructor(clientOrConfig: ArgusClient | ArgusConfig, options: ArgusServiceOptions = {}) {
    this.client = isArgusClient(clientOrConfig)
      ? clientOrConfig
      : new ArgusClient(clientOrConfig, options);
    this.#shutdownTimeoutMs = options.shutdownTimeoutMs ?? 5_000;
  }

  getConfig(): ResolvedConfig {
    return this.client.getConfig();
  }

  get droppedOutcomes(): number {
    return this.client.droppedOutcomes;
  }

  normalizePhone(raw: string, countryIso?: string): string | undefined {
    return this.client.normalizePhone(raw, countryIso);
  }

  evaluateOtpSend(input: EvaluateInput, opts?: CallOptions): Promise<Decision> {
    return this.client.evaluateOtpSend(input, opts);
  }

  evaluateLoginAttempt(input: EvaluateInput, opts?: CallOptions): Promise<Decision> {
    return this.client.evaluateLoginAttempt(input, opts);
  }

  evaluate(eventType: EventType | string, input: EvaluateInput, opts?: CallOptions): Promise<Decision> {
    return this.client.evaluate(eventType, input, opts);
  }

  recordOtpVerify(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.client.recordOtpVerify(decisionId, opts);
  }

  recordOtpSendFailed(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.client.recordOtpSendFailed(decisionId, opts);
  }

  recordLoginSucceeded(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.client.recordLoginSucceeded(decisionId, opts);
  }

  recordLoginFailed(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.client.recordLoginFailed(decisionId, opts);
  }

  recordFraudConfirmed(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.client.recordFraudConfirmed(decisionId, opts);
  }

  recordFalsePositive(decisionId: string, opts?: OutcomeCallOptions): Promise<EventOutcomeResult> {
    return this.client.recordFalsePositive(decisionId, opts);
  }

  recordOutcome(input: OutcomeInput, opts?: CallOptions): Promise<EventOutcomeResult> {
    return this.client.recordOutcome(input, opts);
  }

  recordOutcomeAsync(input: OutcomeInput): boolean {
    return this.client.recordOutcomeAsync(input);
  }

  netIntel(ip: string, opts?: CallOptions): Promise<NetIntel> {
    return this.client.netIntel(ip, opts);
  }

  lookup(ip: string, opts?: LookupOptions): Promise<LookupResult> {
    return this.client.lookup(ip, opts);
  }

  /**
   * NestJS lifecycle hook: stops accepting async outcomes and flushes in-flight reports.
   */
  async onModuleDestroy(): Promise<void> {
    await this.client.shutdown(this.#shutdownTimeoutMs);
  }
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type NestInjectionToken = string | symbol | (abstract new (...args: any[]) => any);

export interface NestFactoryProvider<T> {
  readonly provide: NestInjectionToken;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  readonly useFactory: (...args: any[]) => T | Promise<T>;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  inject?: any[];
}

/**
 * Helper returning a NestJS custom provider definition for `ArgusService`.
 */
export function createArgusProvider(
  config: ArgusConfig,
  options?: ArgusServiceOptions,
  provide: NestInjectionToken = ArgusService,
): NestFactoryProvider<ArgusService> {
  return {
    provide,
    useFactory: () => new ArgusService(config, options),
  };
}

/**
 * Helper returning a NestJS async custom provider definition (e.g. injecting `ConfigService`).
 */
export function createArgusAsyncProvider<TDeps extends readonly unknown[]>(
  factory: (...deps: TDeps) => Promise<{ config: ArgusConfig; options?: ArgusServiceOptions }> | { config: ArgusConfig; options?: ArgusServiceOptions },
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  inject: readonly any[],
  provide: NestInjectionToken = ArgusService,
): NestFactoryProvider<ArgusService> {
  return {
    provide,
    inject: [...inject],
    useFactory: async (...deps: unknown[]) => {
      const { config, options } = await factory(...(deps as unknown as TDeps));
      return new ArgusService(config, options);
    },
  };
}
