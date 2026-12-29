import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { MAX_BREAKER_OPEN_DURATION_MS, type ResolvedConfig } from './config.js';
import type { SafeLogger } from './redact.js';
import type { Clock } from './types.js';

export type BreakerRoute = 'evaluate' | 'events' | 'netintel';

export const ROUTE_EVALUATE = 'evaluate' as const;
export const ROUTE_EVENTS = 'events' as const;
export const ROUTE_NETINTEL = 'netintel' as const;

export const BREAKER_FAILURE_WINDOW_MS = 60_000;
export const BREAKER_STORE_TIMEOUT_MS = 50;
export const BREAKER_STORE_COOLDOWN_MS = 5_000;
export const MAX_ABANDONED_STORE_OPS = 8;

/**
 * Circuit breaker state kept for one route key.
 */
export interface BreakerState {
  /** Consecutive failures within the failure window. */
  readonly failures: number;
  /** Epoch milliseconds when the current/last open period ends (0 when never opened). */
  readonly openUntilMs: number;
}

/**
 * Shared async breaker store interface for a shared cache (e.g. distributed KV store).
 *
 * Implementations should honour `signal`, which aborts after at most 50ms.
 * Even if an implementation ignores `signal` and hangs, the SDK abandons the
 * call at the deadline, cools down the store for 5 seconds, and continues using
 * the in-process memory breaker so evaluations are never stalled.
 */
export interface BreakerStore {
  load(key: string, signal?: AbortSignal): Promise<BreakerState>;
  addFailure(key: string, ttlMs: number, signal?: AbortSignal): Promise<number>;
  clearFailures(key: string, signal?: AbortSignal): Promise<void>;
  open(key: string, state: BreakerState, ttlMs: number, signal?: AbortSignal): Promise<void>;
}

const ZERO_STATE: BreakerState = Object.freeze({ failures: 0, openUntilMs: 0 });

/**
 * Computes the 24-character hex namespace shared across all PanoptID SDKs:
 * first 24 hex characters of `SHA-256(baseUrl + "\n" + apiKey)`.
 */
export function breakerNamespace(baseUrl: string, apiKey: string): string {
  return createHash('sha256').update(`${baseUrl}\n${apiKey}`, 'utf8').digest('hex').slice(0, 24);
}

/**
 * Full route-scoped breaker key: `argus:breaker:<24-hex>:<route>`.
 */
export function breakerKey(baseUrl: string, apiKey: string, route: BreakerRoute): string {
  return `argus:breaker:${breakerNamespace(baseUrl, apiKey)}:${route}`;
}

function clampOpenUntil(openUntilMs: number, nowMs: number): number {
  if (!Number.isFinite(openUntilMs) || openUntilMs <= 0) {
    return 0;
  }
  return Math.min(openUntilMs, nowMs + MAX_BREAKER_OPEN_DURATION_MS);
}

interface MemoryEntry {
  failures: number;
  openUntilMs: number;
  expiresAtMs: number;
}

/**
 * In-process memory breaker store, always active as the local floor even when
 * a shared `BreakerStore` is configured.
 */
export class MemoryBreakerStore implements BreakerStore {
  readonly #clock: Clock;
  readonly #entries = new Map<string, MemoryEntry>();

  constructor(clock: Clock) {
    this.#clock = clock;
  }

  #readEntry(key: string, nowMs: number): MemoryEntry {
    const existing = this.#entries.get(key);
    if (!existing || nowMs >= existing.expiresAtMs) {
      return { failures: 0, openUntilMs: 0, expiresAtMs: 0 };
    }
    return {
      failures: existing.failures,
      openUntilMs: clampOpenUntil(existing.openUntilMs, nowMs),
      expiresAtMs: existing.expiresAtMs,
    };
  }

  loadSync(key: string): BreakerState {
    const nowMs = this.#clock.now();
    const entry = this.#readEntry(key, nowMs);
    return { failures: entry.failures, openUntilMs: entry.openUntilMs };
  }

  addFailureSync(key: string, ttlMs: number): number {
    const nowMs = this.#clock.now();
    const entry = this.#readEntry(key, nowMs);
    entry.failures += 1;
    entry.expiresAtMs = Math.max(entry.expiresAtMs, nowMs + ttlMs);
    this.#entries.set(key, entry);
    return entry.failures;
  }

  clearFailuresSync(key: string): void {
    const nowMs = this.#clock.now();
    const entry = this.#readEntry(key, nowMs);
    if (entry.expiresAtMs === 0) {
      return;
    }
    entry.failures = 0;
    this.#entries.set(key, entry);
  }

  /**
   * Opens the breaker and returns whether it was already open prior to this call.
   * Never shortens an existing open period.
   */
  openSync(key: string, next: BreakerState, ttlMs: number): boolean {
    const nowMs = this.#clock.now();
    const entry = this.#readEntry(key, nowMs);
    const wasOpen = nowMs < entry.openUntilMs;
    const clampedNext = clampOpenUntil(next.openUntilMs, nowMs);
    entry.failures = next.failures;
    if (clampedNext > entry.openUntilMs) {
      entry.openUntilMs = clampedNext;
    }
    entry.expiresAtMs = Math.max(entry.expiresAtMs, nowMs + ttlMs);
    this.#entries.set(key, entry);
    return wasOpen;
  }

  async load(key: string): Promise<BreakerState> {
    return this.loadSync(key);
  }

  async addFailure(key: string, ttlMs: number): Promise<number> {
    return this.addFailureSync(key, ttlMs);
  }

  async clearFailures(key: string): Promise<void> {
    this.clearFailuresSync(key);
  }

  async open(key: string, state: BreakerState, ttlMs: number): Promise<void> {
    this.openSync(key, state, ttlMs);
  }
}

class StoreSkippedError extends Error {
  constructor() {
    super('breaker store is cooling down after a failure');
  }
}

class StoreTimeoutError extends Error {
  constructor() {
    super('breaker store operation did not return in time');
  }
}

export interface StoreRunOptions {
  readonly callerSignal?: AbortSignal;
  /**
   * Optional cap (in ms) on how long the caller awaits the store operation (for example the
   * remaining `evalTimeoutMs` budget). The store operation itself still runs up to `waitMs`
   * in the background so post-response updates finish without falsely cooling down a healthy
   * store. When `<= 0`, the operation runs in the background and the caller returns at once.
   */
  readonly callerWaitMs?: number;
}

/**
 * Wraps a custom async `BreakerStore` with:
 * - hard 50ms timeout race (even when the store ignores `AbortSignal`),
 * - 5-second cooldown on error/timeout/throw, with a single probe after cooldown,
 * - bounded abandoned operations (`MAX_ABANDONED_STORE_OPS = 8`).
 */
export class SharedBreakerStore {
  readonly store: BreakerStore;
  readonly #clock: Clock;
  readonly #logger: SafeLogger;
  #downUntilMs = 0;
  #abandoned = 0;

  constructor(store: BreakerStore, clock: Clock, logger: SafeLogger) {
    this.store = store;
    this.#clock = clock;
    this.#logger = logger;
  }

  get abandonedCount(): number {
    return this.#abandoned;
  }

  #usable(): boolean {
    if (this.#abandoned >= MAX_ABANDONED_STORE_OPS) {
      return false;
    }
    if (this.#downUntilMs === 0) {
      return true;
    }
    const nowMs = this.#clock.now();
    if (nowMs < this.#downUntilMs) {
      return false;
    }
    // Let a single operation probe recovery; concurrent callers keep skipping until it succeeds.
    this.#downUntilMs = nowMs + BREAKER_STORE_COOLDOWN_MS;
    return true;
  }

  #report(err: unknown): void {
    if (err === undefined || err === null) {
      if (this.#downUntilMs !== 0) {
        this.#downUntilMs = 0;
        this.#logger.log('info', 'argus: breaker store works again, circuit breaker state is shared again');
      }
      return;
    }
    const wasHealthy = this.#downUntilMs === 0;
    this.#downUntilMs = this.#clock.now() + BREAKER_STORE_COOLDOWN_MS;
    let rawMessage: unknown;
    try {
      rawMessage = err instanceof Error ? err.message : err;
    } catch {
      rawMessage = '[unserializable error]';
    }
    this.#logger.log(
      wasHealthy ? 'warn' : 'debug',
      'argus: breaker store failed, circuit breaker state is not shared for a while',
      { error: this.#logger.redact(rawMessage as string), retry_in_ms: BREAKER_STORE_COOLDOWN_MS },
    );
  }

  async run<T>(
    waitMs: number,
    operation: (signal: AbortSignal) => Promise<T>,
    callerSignalOrOpts?: AbortSignal | StoreRunOptions,
  ): Promise<{ ok: true; value: T } | { ok: false; error: unknown }> {
    const callerSignal =
      callerSignalOrOpts instanceof AbortSignal ? callerSignalOrOpts : callerSignalOrOpts?.callerSignal;
    const rawCallerWaitMs =
      callerSignalOrOpts instanceof AbortSignal ? undefined : callerSignalOrOpts?.callerWaitMs;

    if (callerSignal?.aborted) {
      return { ok: false, error: callerSignal.reason ?? new StoreTimeoutError() };
    }
    if (!this.#usable()) {
      return { ok: false, error: new StoreSkippedError() };
    }

    const clampedWait = Number.isFinite(waitMs) ? waitMs : BREAKER_STORE_TIMEOUT_MS;
    const effectiveWaitMs = Math.max(1, Math.min(clampedWait, BREAKER_STORE_TIMEOUT_MS));
    const callerBudgetMs =
      rawCallerWaitMs !== undefined && Number.isFinite(rawCallerWaitMs)
        ? Math.floor(rawCallerWaitMs)
        : undefined;

    const opController = new AbortController();
    let settled = false;
    let opTimer: ReturnType<typeof setTimeout> | undefined;

    const opResultPromise = new Promise<{ ok: true; value: T } | { ok: false; error: unknown }>((resolve) => {
      const settle = (outcome: { ok: true; value: T } | { ok: false; error: unknown }): boolean => {
        if (settled) {
          return false;
        }
        settled = true;
        if (opTimer !== undefined) {
          clearTimeout(opTimer);
          opTimer = undefined;
        }
        this.#report(outcome.ok ? undefined : outcome.error);
        resolve(outcome);
        return true;
      };

      opTimer = setTimeout(() => {
        const timeoutErr = new StoreTimeoutError();
        if (settle({ ok: false, error: timeoutErr })) {
          this.#abandoned += 1;
          opController.abort(timeoutErr);
        }
      }, effectiveWaitMs);

      let rawPromise: Promise<T>;
      try {
        rawPromise = Promise.resolve(operation(opController.signal));
      } catch (syncErr) {
        settle({ ok: false, error: syncErr });
        return;
      }

      rawPromise.then(
        (value) => {
          if (!settle({ ok: true, value })) {
            this.#abandoned = Math.max(0, this.#abandoned - 1);
          }
        },
        (err) => {
          if (!settle({ ok: false, error: err })) {
            this.#abandoned = Math.max(0, this.#abandoned - 1);
          }
        },
      );
    });

    if (callerBudgetMs !== undefined && callerBudgetMs <= 0) {
      return { ok: false, error: new StoreTimeoutError() };
    }

    const boundedCallerWaitMs =
      callerBudgetMs !== undefined && callerBudgetMs < effectiveWaitMs ? callerBudgetMs : undefined;

    if (!callerSignal && boundedCallerWaitMs === undefined) {
      return opResultPromise;
    }

    let onCallerAbort: (() => void) | undefined;
    let budgetTimer: ReturnType<typeof setTimeout> | undefined;
    const callerRacePromise = new Promise<{ ok: false; error: unknown }>((resolve) => {
      if (callerSignal?.aborted) {
        resolve({ ok: false, error: callerSignal.reason ?? new StoreTimeoutError() });
        return;
      }
      let raceSettled = false;
      const finishRace = (error: unknown): void => {
        if (raceSettled) {
          return;
        }
        raceSettled = true;
        resolve({ ok: false, error });
      };
      if (callerSignal) {
        onCallerAbort = () => {
          finishRace(callerSignal.reason ?? new StoreTimeoutError());
        };
        callerSignal.addEventListener('abort', onCallerAbort, { once: true });
      }
      if (boundedCallerWaitMs !== undefined) {
        budgetTimer = setTimeout(() => {
          finishRace(new StoreTimeoutError());
        }, boundedCallerWaitMs);
      }
    });

    try {
      return await Promise.race([opResultPromise, callerRacePromise]);
    } finally {
      if (budgetTimer !== undefined) {
        clearTimeout(budgetTimer);
      }
      if (callerSignal && onCallerAbort) {
        callerSignal.removeEventListener('abort', onCallerAbort);
      }
    }
  }
}

export interface BreakerPermit {
  readonly probe: boolean;
  succeeded(): Promise<void>;
  failed(): Promise<void>;
  rejected(): Promise<boolean>;
  open(durationMs: number, failures?: number): Promise<void>;
  release(): void;
}

/**
 * Fail-open circuit breaker for a single Argus route (`evaluate`, `events`, or `netintel`).
 */
export class RouteBreaker {
  readonly route: BreakerRoute;
  readonly key: string;
  readonly #rejectionsKey: string;
  readonly #local: MemoryBreakerStore;
  readonly #shared: SharedBreakerStore | undefined;
  readonly #threshold: number;
  readonly #misconfiguredThreshold: number;
  readonly #openDurationMs: number;
  readonly #clock: Clock;
  readonly #logger: SafeLogger;

  #probing = false;
  #dirty = false;
  #announcedOpenUntilMs = 0;
  #clampedRemoteRawUntilMs = 0;
  #clampedRemoteEffectiveUntilMs = 0;

  constructor(
    route: BreakerRoute,
    cfg: ResolvedConfig,
    local: MemoryBreakerStore,
    shared: SharedBreakerStore | undefined,
    clock: Clock,
    logger: SafeLogger,
  ) {
    this.route = route;
    this.key = breakerKey(cfg.baseUrl, cfg.apiKey, route);
    this.#rejectionsKey = `${this.key}:rejected`;
    this.#local = local;
    this.#shared = shared;
    this.#threshold = cfg.breakerFailureThreshold;
    this.#misconfiguredThreshold = cfg.breakerMisconfigurationThreshold;
    this.#openDurationMs = cfg.breakerOpenDurationMs;
    this.#clock = clock;
    this.#logger = logger;
  }

  get sharedStore(): SharedBreakerStore | undefined {
    return this.#shared;
  }

  /**
   * Reports whether the local breaker view is currently closed (without asking a shared store).
   */
  isClosedLocally(): boolean {
    const nowMs = this.#clock.now();
    const state = this.#local.loadSync(this.key);
    return state.failures < this.#threshold && nowMs >= state.openUntilMs;
  }

  async admit(waitMs: number, callerSignal?: AbortSignal, deadlineMs?: number): Promise<BreakerPermit | undefined> {
    const nowMs = this.#clock.now();
    const localState = this.#local.loadSync(this.key);
    let failures = localState.failures;
    let openUntilMs = clampOpenUntil(localState.openUntilMs, nowMs);

    if (this.#shared && nowMs >= openUntilMs) {
      const admitBudgetMs =
        deadlineMs !== undefined ? Math.max(0, Math.floor(deadlineMs - performance.now())) : undefined;
      if (admitBudgetMs === undefined || admitBudgetMs > 0) {
        const loaded = await this.#shared.run(
          waitMs,
          (signal) => this.#shared!.store.load(this.key, signal),
          {
            ...(callerSignal !== undefined ? { callerSignal } : {}),
            ...(admitBudgetMs !== undefined ? { callerWaitMs: admitBudgetMs } : {}),
          },
        );
        if (loaded.ok && loaded.value) {
          const remote = loaded.value;
          if (typeof remote.failures === 'number' && Number.isFinite(remote.failures)) {
            failures = Math.max(failures, Math.max(0, Math.trunc(remote.failures)));
          }
          const remoteOpenUntil = this.#clampRemoteOpenUntil(remote.openUntilMs, nowMs);

          if (remoteOpenUntil > openUntilMs) {
            openUntilMs = remoteOpenUntil;
            if (openUntilMs > nowMs) {
              this.#local.openSync(
                this.key,
                { failures, openUntilMs },
                (openUntilMs - nowMs) + BREAKER_FAILURE_WINDOW_MS,
              );
            }
          }
        }
      }
    }

    if (nowMs < openUntilMs) {
      this.#announceSkips(openUntilMs);
      return undefined;
    }

    if (failures < this.#threshold) {
      if (failures > 0) {
        this.#dirty = true;
      }
      return this.#createPermit(false, waitMs, callerSignal, deadlineMs);
    }

    if (this.#probing) {
      return undefined;
    }
    this.#probing = true;
    return this.#createPermit(true, waitMs, callerSignal, deadlineMs);
  }

  #createPermit(
    probe: boolean,
    waitMs: number,
    callerSignal?: AbortSignal,
    deadlineMs?: number,
  ): BreakerPermit {
    let released = false;
    const postResponseRunOpts = (): StoreRunOptions | undefined => {
      if (callerSignal?.aborted) {
        // Return immediately to an aborted caller while letting shared writes finish in the background.
        return { callerWaitMs: 0 };
      }
      const remainingMs =
        deadlineMs !== undefined ? Math.max(0, Math.floor(deadlineMs - performance.now())) : undefined;
      if (callerSignal === undefined && remainingMs === undefined) {
        return undefined;
      }
      return {
        ...(callerSignal !== undefined ? { callerSignal } : {}),
        ...(remainingMs !== undefined ? { callerWaitMs: remainingMs } : {}),
      };
    };

    return {
      probe,
      succeeded: async () => {
        if (this.#clock.now() < this.#local.loadSync(this.key).openUntilMs) {
          return;
        }
        if (!probe && !this.#dirty) {
          return;
        }
        // Ask the shared store, then clear, as one sequence that always runs to its end: only the
        // caller's wait is bounded. Giving up on the peer check instead would treat "unknown" as
        // "not open" and wipe the failure streak of a breaker that a peer has just opened.
        await this.#withinBudget(this.#recover(probe, waitMs), postResponseRunOpts());
      },
      failed: async () => {
        this.#dirty = true;
        if (probe) {
          await this.#openBoth(this.#openDurationMs, this.#threshold, waitMs, postResponseRunOpts());
          return;
        }
        const sinceMs = this.#clock.now();
        const localFailures = this.#local.addFailureSync(this.key, BREAKER_FAILURE_WINDOW_MS);
        if (localFailures === this.#threshold) {
          this.#openLocally(sinceMs, this.#openDurationMs, localFailures);
        }
        if (!this.#shared) {
          return;
        }
        await this.#shared.run(
          waitMs,
          async (signal) => {
            const sharedFailures = await this.#shared!.store.addFailure(this.key, BREAKER_FAILURE_WINDOW_MS, signal);
            if (sharedFailures !== this.#threshold || signal.aborted) {
              return;
            }
            this.#openLocally(sinceMs, this.#openDurationMs, sharedFailures);
            const state: BreakerState = {
              failures: this.#threshold,
              openUntilMs: sinceMs + this.#openDurationMs,
            };
            await this.#shared!.store.open(this.key, state, this.#openDurationMs + BREAKER_FAILURE_WINDOW_MS, signal);
          },
          postResponseRunOpts(),
        );
      },
      rejected: async () => {
        this.#dirty = true;
        const count = this.#local.addFailureSync(this.#rejectionsKey, BREAKER_FAILURE_WINDOW_MS);
        if (!probe && count < this.#misconfiguredThreshold) {
          return false;
        }
        await this.#openBoth(this.#openDurationMs, 0, waitMs, postResponseRunOpts());
        return true;
      },
      open: async (durationMs: number, failures = 0) => {
        await this.#openBoth(durationMs, failures, waitMs, postResponseRunOpts());
      },
      release: () => {
        if (probe && !released) {
          released = true;
          this.#probing = false;
        }
      },
    };
  }

  #clampRemoteOpenUntil(raw: unknown, nowMs: number): number {
    const rawRemoteOpenUntil =
      typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? raw : 0;
    if (
      this.#clampedRemoteEffectiveUntilMs > 0 &&
      rawRemoteOpenUntil === this.#clampedRemoteRawUntilMs
    ) {
      // Same corrupt entry as before, even once it is less than 1h away: its period is already over or capped.
      return this.#clampedRemoteEffectiveUntilMs;
    }
    if (rawRemoteOpenUntil > nowMs + MAX_BREAKER_OPEN_DURATION_MS) {
      if (this.#clampedRemoteEffectiveUntilMs > 0 && rawRemoteOpenUntil <= this.#clampedRemoteRawUntilMs) {
        // Already observed this corrupt far-future timestamp; keep its original 1h cap so it cannot slide forward.
        return this.#clampedRemoteEffectiveUntilMs;
      }
      const capped = nowMs + MAX_BREAKER_OPEN_DURATION_MS;
      this.#clampedRemoteRawUntilMs = rawRemoteOpenUntil;
      this.#clampedRemoteEffectiveUntilMs = capped;
      return capped;
    }
    this.#clampedRemoteRawUntilMs = 0;
    this.#clampedRemoteEffectiveUntilMs = 0;
    return clampOpenUntil(rawRemoteOpenUntil, nowMs);
  }

  async #recover(probe: boolean, waitMs: number): Promise<void> {
    if (await this.#openedByPeer(waitMs)) {
      this.#dirty = true;
      return;
    }
    // Re-check local state after awaiting the shared store in case a concurrent
    // in-process failure or HTTP 429 opened the breaker while we yielded.
    if (this.#clock.now() < this.#local.loadSync(this.key).openUntilMs) {
      this.#dirty = true;
      return;
    }
    this.#dirty = false;
    this.#local.clearFailuresSync(this.key);
    this.#local.clearFailuresSync(this.#rejectionsKey);
    if (this.#shared) {
      await this.#shared.run(waitMs, (signal) => this.#shared!.store.clearFailures(this.key, signal));
    }
    if (probe) {
      this.#logger.log('info', 'argus: circuit breaker closed, the endpoint has recovered', {
        op: this.route,
      });
    }
  }

  /** Awaits `work` for at most the caller's remaining budget; `work` itself keeps running. */
  async #withinBudget(work: Promise<void>, opts?: StoreRunOptions): Promise<void> {
    work.catch(() => {});
    if (!this.#shared || !opts) {
      return work;
    }
    const { callerSignal, callerWaitMs } = opts;
    if (callerSignal?.aborted || (callerWaitMs !== undefined && callerWaitMs <= 0)) {
      return;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    let onAbort: (() => void) | undefined;
    const cutoff = new Promise<void>((resolve) => {
      if (callerWaitMs !== undefined) {
        timer = setTimeout(resolve, callerWaitMs);
      }
      if (callerSignal) {
        onAbort = () => resolve();
        callerSignal.addEventListener('abort', onAbort, { once: true });
      }
    });
    try {
      await Promise.race([work, cutoff]);
    } finally {
      clearTimeout(timer);
      if (callerSignal && onAbort) {
        callerSignal.removeEventListener('abort', onAbort);
      }
    }
  }

  /**
   * Checks whether a peer process has opened the shared breaker while this call
   * was in flight, and mirrors any active open window into the local store.
   */
  async #openedByPeer(waitMs: number): Promise<boolean> {
    if (!this.#shared) {
      return false;
    }
    const loaded = await this.#shared.run(waitMs, (signal) => this.#shared!.store.load(this.key, signal));
    if (!loaded.ok || !loaded.value) {
      return false;
    }
    const nowMs = this.#clock.now();
    const remote = loaded.value;
    const remoteOpenUntil = this.#clampRemoteOpenUntil(remote.openUntilMs, nowMs);
    if (nowMs >= remoteOpenUntil) {
      return false;
    }
    const remoteFailures =
      typeof remote.failures === 'number' && Number.isFinite(remote.failures)
        ? Math.max(0, Math.trunc(remote.failures))
        : 0;
    const failures = Math.max(this.#threshold, remoteFailures);
    this.#local.openSync(
      this.key,
      { failures, openUntilMs: remoteOpenUntil },
      (remoteOpenUntil - nowMs) + BREAKER_FAILURE_WINDOW_MS,
    );
    return true;
  }

  async #openBoth(durationMs: number, failures: number, waitMs: number, runOpts?: StoreRunOptions): Promise<void> {
    const sinceMs = this.#clock.now();
    this.#openLocally(sinceMs, durationMs, failures);
    if (this.#shared) {
      const state: BreakerState = {
        failures: this.#threshold,
        openUntilMs: sinceMs + durationMs,
      };
      await this.#shared.run(
        waitMs,
        (signal) => this.#shared!.store.open(this.key, state, durationMs + BREAKER_FAILURE_WINDOW_MS, signal),
        runOpts,
      );
    }
    this.#dirty = true;
  }

  #openLocally(sinceMs: number, durationMs: number, failures: number): void {
    const state: BreakerState = {
      failures: this.#threshold,
      openUntilMs: sinceMs + durationMs,
    };
    const wasOpen = this.#local.openSync(this.key, state, durationMs + BREAKER_FAILURE_WINDOW_MS);
    if (wasOpen || failures === 0) {
      return;
    }
    this.#logger.log('warn', 'argus: circuit breaker opened, calls fail open without reaching Argus', {
      op: this.route,
      consecutive_failures: failures,
      open_for_ms: durationMs,
    });
  }

  #announceSkips(openUntilMs: number): void {
    const isNewPeriod = this.#announcedOpenUntilMs !== openUntilMs;
    if (isNewPeriod) {
      this.#announcedOpenUntilMs = openUntilMs;
    }
    this.#logger.log(isNewPeriod ? 'warn' : 'debug', 'argus: circuit breaker is open, failing open', {
      op: this.route,
      open_until: new Date(openUntilMs).toISOString(),
    });
  }
}

export { ZERO_STATE };
