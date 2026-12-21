import { createHmac } from 'node:crypto';
import { InvalidConfigError } from './errors.js';
import { REDACTED } from './redact.js';

export type EntityKind = 'phone' | 'account' | 'device';

export const KIND_PHONE: EntityKind = 'phone';
export const KIND_ACCOUNT: EntityKind = 'account';
export const KIND_DEVICE: EntityKind = 'device';

const KEY_VERSION_PATTERN = /^v[1-9][0-9]*$/;
const ENTITY_HASH_PATTERN = /^v[1-9][0-9]*:[0-9a-f]{64}$/;
const STRICT_E164_PATTERN = /^\+[1-9][0-9]{6,14}$/;

function isAsciiSpaceCode(code: number): boolean {
  // Exact whitespace set shared across all PanoptID SDKs:
  // space (0x20), \t (0x09), \n (0x0A), \r (0x0D), \0 (0x00), \v (0x0B).
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0d ||
    code === 0x00 ||
    code === 0x0b
  );
}

/**
 * Trims ONLY ` \t\n\r\0\v` from the start and end of a string.
 * Unlike `String.prototype.trim()`, Unicode whitespace (e.g. U+00A0) and `\f`
 * are preserved verbatim so all PanoptID SDKs compute identical hashes.
 */
export function trimAsciiSpace(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && isAsciiSpaceCode(value.charCodeAt(start))) {
    start += 1;
  }
  while (end > start && isAsciiSpaceCode(value.charCodeAt(end - 1))) {
    end -= 1;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

/**
 * Lower-cases ASCII A-Z only and leaves every other character untouched.
 */
export function asciiLower(value: string): string {
  let changed = false;
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0x41 && code <= 0x5a) {
      if (!changed) {
        out = value.slice(0, i);
        changed = true;
      }
      out += String.fromCharCode(code + 32);
    } else if (changed) {
      out += value[i] ?? '';
    }
  }
  return changed ? out : value;
}

/**
 * Upper-cases ASCII a-z only and leaves every other character untouched.
 */
export function asciiUpper(value: string): string {
  let changed = false;
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0x61 && code <= 0x7a) {
      if (!changed) {
        out = value.slice(0, i);
        changed = true;
      }
      out += String.fromCharCode(code - 32);
    } else if (changed) {
      out += value[i] ?? '';
    }
  }
  return changed ? out : value;
}

/**
 * Canonical form of an account identifier: trimmed of ` \t\n\r\0\v` and ASCII-lowercased.
 */
export function canonicalAccount(accountId: string): string {
  return asciiLower(trimAsciiSpace(accountId));
}

/**
 * Canonical form of a device identifier: trimmed of ` \t\n\r\0\v`, case preserved.
 */
export function canonicalDevice(deviceId: string): string {
  return trimAsciiSpace(deviceId);
}

/**
 * Returns true if `keyVersion` matches `^v[1-9][0-9]*$`.
 */
export function isValidKeyVersion(keyVersion: string): boolean {
  return KEY_VERSION_PATTERN.test(keyVersion);
}

/**
 * Returns true if `value` matches the wire format `<keyVersion>:<64-lowercase-hex>`.
 */
export function isValidEntityHash(value: string): boolean {
  return ENTITY_HASH_PATTERN.test(value);
}

/**
 * Pseudonymizes entity identifiers according to the PanoptID Argus specification:
 *
 *   `<keyVersion>:<lowercase_hex(HMAC-SHA256(secret, kind + ":" + canonical))>`
 *
 * The secret is captured inside a private closure and excluded from JSON
 * serialization and `util.inspect`.
 */
export class EntityHasher {
  readonly #keyVersion: string;
  readonly #mac: (message: string) => string;

  constructor(secret: string, keyVersion = 'v1') {
    if (typeof secret !== 'string' || secret === '') {
      throw new InvalidConfigError('hmacSecret is required');
    }
    if (typeof keyVersion !== 'string' || !isValidKeyVersion(keyVersion)) {
      throw new InvalidConfigError('hmacKeyVersion must match ^v[1-9][0-9]*$');
    }
    const keyBytes = Buffer.from(secret, 'utf8');
    this.#keyVersion = keyVersion;
    this.#mac = (message: string): string => {
      return createHmac('sha256', keyBytes).update(message, 'utf8').digest('hex');
    };
  }

  get keyVersion(): string {
    return this.#keyVersion;
  }

  /**
   * Hashes an already canonical value under the given domain (`phone`, `account`, or `device`).
   */
  hash(kind: EntityKind, canonical: string): string {
    return `${this.#keyVersion}:${this.#mac(`${kind}:${canonical}`)}`;
  }

  /**
   * Hashes a phone number in strict E.164 format (`^\+[1-9][0-9]{6,14}$`).
   * Throws a `RangeError` if `e164` is not strict E.164.
   */
  hashPhone(e164: string): string {
    if (!STRICT_E164_PATTERN.test(e164)) {
      throw new RangeError('Phone number must be in strict E.164 format (+[1-9][0-9]{6,14})');
    }
    return this.hash(KIND_PHONE, e164);
  }

  /**
   * Hashes an account identifier after trimming ` \t\n\r\0\v` and ASCII-lowercasing.
   */
  hashAccount(accountId: string): string {
    return this.hash(KIND_ACCOUNT, canonicalAccount(accountId));
  }

  /**
   * Hashes a device identifier after trimming ` \t\n\r\0\v`. Case is preserved.
   */
  hashDevice(deviceId: string): string {
    return this.hash(KIND_DEVICE, canonicalDevice(deviceId));
  }

  toJSON(): Record<string, string> {
    return {
      keyVersion: this.#keyVersion,
      secret: REDACTED,
    };
  }

  toString(): string {
    return `EntityHasher(keyVersion=${this.#keyVersion}, secret=${REDACTED})`;
  }

  [Symbol.for('nodejs.util.inspect.custom')](): Record<string, string> {
    return this.toJSON();
  }
}
