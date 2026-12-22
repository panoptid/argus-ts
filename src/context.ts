import { asciiLower } from './hash.js';

const MAX_CONTEXT_ENTRIES = 16;
const MIN_CONTEXT_KEY_BYTES = 2;
const MAX_CONTEXT_KEY_BYTES = 32;
const MIN_CONTEXT_VALUE_BYTES = 1;
const MAX_CONTEXT_VALUE_BYTES = 64;

const EXACT_SENSITIVE_KEYS = new Set<string>([
  'ip',
  'ip_address',
  'ipaddress',
  'client_ip',
  'clientip',
  'remote_ip',
  'remoteip',
  'user_ip',
  'userip',
  'sid',
  'card_number',
  'cardnumber',
  'session',
  'session_id',
  'sessionid',
  'phone_hash',
  'phonehash',
  'phonenumber',
  'account_hash',
  'accounthash',
  'device_hash',
  'devicehash',
  'emailaddress',
  'auth_code',
  'authcode',
  'smscode',
  'otpcode',
  'first_name',
  'firstname',
  'last_name',
  'lastname',
  'full_name',
  'fullname',
  'middle_name',
  'middlename',
  'user_id',
  'userid',
  'account_id',
  'accountid',
  'device_id',
  'deviceid',
  'customer_id',
  'customerid',
  'client_id',
  'clientid',
  'member_id',
  'memberid',
  'api_key',
  'apikey',
  'access_token',
  'accesstoken',
  'refresh_token',
  'refreshtoken',
  'id_token',
  'idtoken',
  'auth_token',
  'authtoken',
  'bearer_token',
  'bearertoken',
  'csrf_token',
  'csrftoken',
]);

const STRONG_SENSITIVE_STEMS = new Set<string>([
  'phone',
  'msisdn',
  'email',
  'mail',
  'password',
  'passwd',
  'pwd',
  'secret',
  'token',
  'jwt',
  'authorization',
  'cookie',
  'otp',
  'code',
  'pin',
  'pan',
  'inn',
  'card',
  'cvv',
  'cvc',
  'ssn',
  'passport',
  'username',
  'login',
  'address',
  'dob',
  'iban',
  'iin',
  'nik',
  'snils',
  'imei',
  'imsi',
  'iccid',
]);

const METADATA_SUFFIXES = new Set<string>([
  'type',
  'status',
  'verified',
  'kind',
  'mode',
  'method',
  'channel',
  'count',
  'tier',
  'level',
  'enabled',
  'present',
  'required',
  'policy',
  'provider',
  'source',
  'format',
  'version',
]);

const EXACT_SECRET_PREFIXES: readonly string[] = [
  'sk_live_',
  'sk_test_',
  'sk_proj_',
  'pk_live_',
  'pk_test_',
  'rk_live_',
  'rk_test_',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'github_pat_',
  'glpat-',
  'xoxb-',
  'xoxp-',
  'xoxa-',
  'xoxr-',
  'xoxs-',
  'xoxe-',
];

export interface SanitizedContextResult {
  readonly clean: Record<string, string> | undefined;
  readonly dropped: number;
  readonly isMap: boolean;
}

/**
 * Applies the canonical cross-SDK normalization and filtering algorithm for
 * `attributes.context`. Uses `Object.create(null)` so prototype property names
 * (`constructor`, `toString`, `__proto__`) never collide during deduplication.
 */
export function sanitizeContext(raw: unknown): SanitizedContextResult {
  if (raw === undefined || raw === null) {
    return { clean: undefined, dropped: 0, isMap: false };
  }
  if (raw instanceof Map) {
    return { clean: undefined, dropped: raw.size, isMap: true };
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return { clean: undefined, dropped: 1, isMap: false };
  }

  const record = raw as Record<string, unknown>;
  const rawKeys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  let clean: Record<string, string> | undefined;
  let size = 0;
  let dropped = 0;

  for (const rawKey of rawKeys) {
    if (!Object.hasOwn(record, rawKey)) {
      continue;
    }
    const rawVal = record[rawKey];
    if (typeof rawVal !== 'string') {
      dropped++;
      continue;
    }
    const key = asciiLower(asciiTrim(rawKey));
    const val = asciiLower(asciiTrim(rawVal));
    if (!isValidContextKey(key) || !isValidContextValue(val)) {
      dropped++;
      continue;
    }
    if (clean !== undefined && Object.hasOwn(clean, key)) {
      dropped++;
      continue;
    }
    if (size >= MAX_CONTEXT_ENTRIES) {
      dropped++;
      continue;
    }
    if (clean === undefined) {
      clean = Object.create(null) as Record<string, string>;
    }
    clean[key] = val;
    size++;
  }

  return { clean, dropped, isMap: false };
}

export function isValidContextKey(key: string): boolean {
  return isValidContextKeySyntax(key) && !isSensitiveContextKey(key);
}

export function isValidContextValue(val: string): boolean {
  return isValidContextValueSyntax(val) && !isUnambiguousRawPii(val) && !isPiiOrSecretContextValue(val);
}

function isValidContextKeySyntax(key: string): boolean {
  if (key.length < MIN_CONTEXT_KEY_BYTES || key.length > MAX_CONTEXT_KEY_BYTES) {
    return false;
  }
  const c0 = key.charCodeAt(0);
  if (c0 < 97 || c0 > 122) {
    return false;
  }
  for (let i = 1; i < key.length; i++) {
    const c = key.charCodeAt(i);
    const isLower = c >= 97 && c <= 122;
    const isDigit = c >= 48 && c <= 57;
    if (!isLower && !isDigit && c !== 95) {
      return false;
    }
  }
  return true;
}

function isValidContextValueSyntax(val: string): boolean {
  if (val.length < MIN_CONTEXT_VALUE_BYTES || val.length > MAX_CONTEXT_VALUE_BYTES) {
    return false;
  }
  if (!isAsciiAlnumLower(val.charCodeAt(0))) {
    return false;
  }
  for (let i = 1; i < val.length; i++) {
    const c = val.charCodeAt(i);
    if (!isAsciiAlnumLower(c) && c !== 95 && c !== 46 && c !== 58 && c !== 47 && c !== 45) {
      return false;
    }
  }
  return true;
}

function isSensitiveContextKey(key: string): boolean {
  const lower = asciiLower(key);
  if (EXACT_SENSITIVE_KEYS.has(lower)) {
    return true;
  }
  const segs = lower.split('_');
  if (segs.length >= 2 && METADATA_SUFFIXES.has(segs[segs.length - 1]!)) {
    return false;
  }
  for (const seg of segs) {
    if (STRONG_SENSITIVE_STEMS.has(seg)) {
      return true;
    }
  }
  return false;
}

function isPiiOrSecretContextValue(val: string): boolean {
  const lower = asciiLower(val);
  if (lower === '') {
    return false;
  }
  if (hasSecretTokenPrefix(lower)) {
    return true;
  }
  if (isUuid(lower) || isVersionedHashPrefix(lower) || hasConsecutiveHex(lower, 32)) {
    return true;
  }
  if (isIpv4Like(lower) || isMacAddress(lower) || isIpv6Like(lower)) {
    return true;
  }
  return isDigitHeavyIdentifier(lower);
}

function hasSecretTokenPrefix(lower: string): boolean {
  if (lower.startsWith('arg_') && lower.length >= 12) {
    let underscores = 0;
    for (let i = 0; i < lower.length; i++) {
      if (lower.charCodeAt(i) === 95) {
        underscores++;
      }
    }
    if (underscores >= 2) {
      return true;
    }
  }
  if (lower.startsWith('eyj') && lower.length >= 16) {
    return true;
  }
  if ((lower.startsWith('akia') || lower.startsWith('asia')) && lower.length === 20 && isAllAsciiAlnumLower(lower)) {
    return true;
  }
  for (const pfx of EXACT_SECRET_PREFIXES) {
    if (lower.startsWith(pfx)) {
      return true;
    }
  }
  return false;
}

function isUnambiguousRawPii(val: string): boolean {
  if (val.includes('@')) {
    return true;
  }
  if (val.length < 9 || val.charCodeAt(0) !== 43) {
    return false;
  }
  let digits = 0;
  for (let i = 1; i < val.length; i++) {
    const c = val.charCodeAt(i);
    if (isAsciiDigit(c)) {
      digits++;
    } else if (c !== 45 && c !== 46 && c !== 32 && c !== 40 && c !== 41) {
      return false;
    }
  }
  return digits >= 8;
}

function isUuid(s: string): boolean {
  if (s.length !== 36) {
    return false;
  }
  for (let i = 0; i < 36; i++) {
    if (i === 8 || i === 13 || i === 18 || i === 23) {
      if (s.charCodeAt(i) !== 45) {
        return false;
      }
    } else if (!isLowerHex(s.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

function isVersionedHashPrefix(s: string): boolean {
  const colon = s.indexOf(':');
  if (colon < 2 || s.length - colon - 1 < 32) {
    return false;
  }
  if (s.charCodeAt(0) !== 118) {
    return false;
  }
  const c1 = s.charCodeAt(1);
  if (c1 < 49 || c1 > 57) {
    return false;
  }
  for (let i = 2; i < colon; i++) {
    if (!isAsciiDigit(s.charCodeAt(i))) {
      return false;
    }
  }
  for (let i = colon + 1; i < s.length; i++) {
    if (!isLowerHex(s.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

function hasConsecutiveHex(s: string, minRun: number): boolean {
  let run = 0;
  for (let i = 0; i < s.length; i++) {
    if (isLowerHex(s.charCodeAt(i))) {
      run++;
      if (run >= minRun) {
        return true;
      }
    } else {
      run = 0;
    }
  }
  return false;
}

function isCanonicalIpv4Octets(parts: readonly string[]): boolean {
  if (parts.length !== 4) {
    return false;
  }
  for (const p of parts) {
    if (p.length === 0 || p.length > 3) {
      return false;
    }
    if (p.length > 1 && p.charCodeAt(0) === 48) {
      return false;
    }
    let val = 0;
    for (let i = 0; i < p.length; i++) {
      const c = p.charCodeAt(i);
      if (!isAsciiDigit(c)) {
        return false;
      }
      val = val * 10 + (c - 48);
    }
    if (val > 255) {
      return false;
    }
  }
  return true;
}

function isCanonicalIpv4(s: string): boolean {
  return isCanonicalIpv4Octets(s.split('.'));
}

function isIpv4Like(s: string): boolean {
  if (isCanonicalIpv4(s)) {
    return true;
  }
  const slash = s.indexOf('/');
  if (slash > 0 && isCanonicalIpv4(s.slice(0, slash))) {
    return true;
  }
  const colon = s.indexOf(':');
  if (colon > 0 && isCanonicalIpv4(s.slice(0, colon)) && isAllAsciiDigitsNonEmpty(s.slice(colon + 1))) {
    return true;
  }
  const parts = s.split('-');
  if (parts.length === 4) {
    return isCanonicalIpv4Octets(parts);
  }
  if (parts.length === 5 && (parts[0] === 'ip' || parts[0]!.endsWith('_ip'))) {
    return isCanonicalIpv4Octets(parts.slice(1));
  }
  return false;
}

function isMacAddress(s: string): boolean {
  if (s.length !== 17) {
    return false;
  }
  const sep = s.charCodeAt(2);
  if (sep !== 58 && sep !== 45) {
    return false;
  }
  for (let i = 0; i < 17; i++) {
    if ((i + 1) % 3 === 0) {
      if (s.charCodeAt(i) !== sep) {
        return false;
      }
    } else if (!isLowerHex(s.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

function isIpv6Like(s: string): boolean {
  const slash = s.indexOf('/');
  if (slash >= 0) {
    const prefixLen = s.slice(slash + 1);
    if (prefixLen.length < 1 || prefixLen.length > 3 || !isAllAsciiDigitsNonEmpty(prefixLen)) {
      return false;
    }
    s = s.slice(0, slash);
  }
  let colons = 0;
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) === 58) {
      colons++;
    }
  }
  if (colons < 2 || s.includes(':::')) {
    return false;
  }
  const compressed = s.split('::');
  if (compressed.length > 2) {
    return false;
  }
  const validateSide = (side: string, allowTrailingIpv4: boolean): number => {
    if (side === '') {
      return 0;
    }
    const parts = side.split(':');
    let count = 0;
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i]!;
      if (i === parts.length - 1 && allowTrailingIpv4 && p.includes('.')) {
        if (!isCanonicalIpv4(p)) {
          return -1;
        }
        count += 2;
        continue;
      }
      if (p.length < 1 || p.length > 4) {
        return -1;
      }
      for (let j = 0; j < p.length; j++) {
        if (!isLowerHex(p.charCodeAt(j))) {
          return -1;
        }
      }
      count++;
    }
    return count;
  };
  if (compressed.length === 1) {
    return validateSide(compressed[0]!, true) === 8;
  }
  const left = validateSide(compressed[0]!, false);
  const right = validateSide(compressed[1]!, true);
  return left >= 0 && right >= 0 && left + right < 8;
}

function isDigitHeavyIdentifier(s: string): boolean {
  let digitRun = 0;
  let totalDigits = 0;
  let onlyDigitsAndSep = true;
  let onlyDigitsAndDot = true;
  let hasDot = false;

  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (isAsciiDigit(c)) {
      digitRun++;
      totalDigits++;
      if (digitRun >= 10) {
        return true;
      }
      continue;
    }
    digitRun = 0;
    if (c === 45 || c === 95 || c === 47 || c === 58) {
      onlyDigitsAndDot = false;
    } else if (c === 46) {
      hasDot = true;
    } else {
      onlyDigitsAndSep = false;
      onlyDigitsAndDot = false;
    }
  }

  if (onlyDigitsAndSep && totalDigits >= 10) {
    if (onlyDigitsAndDot && hasDot && isAllowedFourPartVersion(s, totalDigits)) {
      return false;
    }
    return true;
  }
  return false;
}

function isAllowedFourPartVersion(s: string, totalDigits: number): boolean {
  if (totalDigits > 12) {
    return false;
  }
  const groups = s.split('.');
  if (groups.length !== 4) {
    return false;
  }
  for (const g of groups) {
    if (g.length === 0) {
      return false;
    }
  }
  return groups[0]!.length <= 3 && groups[1]!.length <= 3;
}

function asciiTrim(s: string): string {
  let start = 0;
  while (start < s.length && isAsciiWhitespace(s.charCodeAt(start))) {
    start++;
  }
  let end = s.length;
  while (end > start && isAsciiWhitespace(s.charCodeAt(end - 1))) {
    end--;
  }
  return s.slice(start, end);
}

function isAsciiWhitespace(c: number): boolean {
  return c === 32 || (c >= 9 && c <= 13);
}

function isAsciiAlnumLower(c: number): boolean {
  return (c >= 97 && c <= 122) || (c >= 48 && c <= 57);
}

function isAsciiDigit(c: number): boolean {
  return c >= 48 && c <= 57;
}

function isLowerHex(c: number): boolean {
  return (c >= 48 && c <= 57) || (c >= 97 && c <= 102);
}

function isAllAsciiDigitsNonEmpty(s: string): boolean {
  if (s.length === 0) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    if (!isAsciiDigit(s.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

function isAllAsciiAlnumLower(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (!isAsciiAlnumLower(s.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}
