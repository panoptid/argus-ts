import { parseCountryIso } from '../config.js';
import { CALLING_CODES_BY_COUNTRY } from './dialCodeMap.js';

const STRICT_E164_PATTERN = /^\+[1-9][0-9]{6,14}$/;
const INTERNATIONAL_PATTERN = /^[^0-9+]*(?:\+|00)/;
const TRUNK_MARKER_PATTERN = /\([ \t\n\f\r\v]*0[ \t\n\f\r\v]*\)/g;

/**
 * Custom phone normalizer interface. Return strict E.164 (`+[1-9][0-9]{6,14}`)
 * or `undefined` when the input cannot be read.
 */
export interface PhoneNormalizer {
  normalizePhone(raw: string, defaultCountryIso?: string): string | undefined;
}

/**
 * Exact national significant number length for calling codes whose national numbers,
 * mobile and fixed alike, all have the same length (29 entries).
 */
export const NATIONAL_LENGTHS: Readonly<Record<string, number>> = Object.freeze({
  '1': 10, '7': 10, '27': 9, '30': 10, '31': 9, '33': 9, '34': 9, '40': 9, '41': 9, '45': 8,
  '47': 8, '48': 9, '52': 10, '56': 9, '57': 10, '58': 10, '61': 9, '65': 8, '90': 10, '91': 10,
  '98': 10, '351': 9, '375': 9, '380': 9, '420': 9, '421': 9, '852': 8, '994': 9, '995': 9,
});

export interface TrunkRule {
  readonly trunk: string;
  readonly code: string;
  readonly length: number;
}

/**
 * Countries whose national format starts with a simple trunk prefix (65 entries).
 * The "8" rule is restricted to RU and KZ with exactly 10 national digits so
 * international numbers without "+" (e.g. Vietnam 84, Cambodia 855, China 86) are
 * never misread.
 */
export const TRUNK_RULES: Readonly<Record<string, TrunkRule>> = Object.freeze({
  RU: { trunk: '8', code: '7', length: 10 },
  KZ: { trunk: '8', code: '7', length: 10 },
  BY: { trunk: '80', code: '375', length: 9 },

  // South-East and East Asia, Oceania.
  ID: { trunk: '0', code: '62', length: 0 },
  MY: { trunk: '0', code: '60', length: 0 },
  PH: { trunk: '0', code: '63', length: 0 },
  TH: { trunk: '0', code: '66', length: 0 },
  VN: { trunk: '0', code: '84', length: 0 },
  KH: { trunk: '0', code: '855', length: 0 },
  LA: { trunk: '0', code: '856', length: 0 },
  MM: { trunk: '0', code: '95', length: 0 },
  JP: { trunk: '0', code: '81', length: 0 },
  KR: { trunk: '0', code: '82', length: 0 },
  CN: { trunk: '0', code: '86', length: 0 },
  TW: { trunk: '0', code: '886', length: 0 },
  AU: { trunk: '0', code: '61', length: 0 },
  NZ: { trunk: '0', code: '64', length: 0 },

  // South Asia.
  BD: { trunk: '0', code: '880', length: 0 },
  IN: { trunk: '0', code: '91', length: 0 },
  PK: { trunk: '0', code: '92', length: 0 },
  LK: { trunk: '0', code: '94', length: 0 },
  NP: { trunk: '0', code: '977', length: 0 },
  AF: { trunk: '0', code: '93', length: 0 },

  // Middle East, Caucasus and Central Asia.
  IR: { trunk: '0', code: '98', length: 0 },
  TR: { trunk: '0', code: '90', length: 0 },
  IQ: { trunk: '0', code: '964', length: 0 },
  SA: { trunk: '0', code: '966', length: 0 },
  AE: { trunk: '0', code: '971', length: 0 },
  IL: { trunk: '0', code: '972', length: 0 },
  JO: { trunk: '0', code: '962', length: 0 },
  AZ: { trunk: '0', code: '994', length: 0 },
  GE: { trunk: '0', code: '995', length: 0 },
  AM: { trunk: '0', code: '374', length: 0 },
  KG: { trunk: '0', code: '996', length: 0 },

  // Africa.
  EG: { trunk: '0', code: '20', length: 0 },
  MA: { trunk: '0', code: '212', length: 0 },
  DZ: { trunk: '0', code: '213', length: 0 },
  ZA: { trunk: '0', code: '27', length: 0 },
  NG: { trunk: '0', code: '234', length: 0 },
  KE: { trunk: '0', code: '254', length: 0 },
  TZ: { trunk: '0', code: '255', length: 0 },
  UG: { trunk: '0', code: '256', length: 0 },
  GH: { trunk: '0', code: '233', length: 0 },
  ET: { trunk: '0', code: '251', length: 0 },
  RW: { trunk: '0', code: '250', length: 0 },

  // Europe.
  GB: { trunk: '0', code: '44', length: 0 },
  DE: { trunk: '0', code: '49', length: 0 },
  FR: { trunk: '0', code: '33', length: 0 },
  NL: { trunk: '0', code: '31', length: 0 },
  BE: { trunk: '0', code: '32', length: 0 },
  AT: { trunk: '0', code: '43', length: 0 },
  CH: { trunk: '0', code: '41', length: 0 },
  SE: { trunk: '0', code: '46', length: 0 },
  FI: { trunk: '0', code: '358', length: 0 },
  IE: { trunk: '0', code: '353', length: 0 },
  RO: { trunk: '0', code: '40', length: 0 },
  BG: { trunk: '0', code: '359', length: 0 },
  RS: { trunk: '0', code: '381', length: 0 },
  HR: { trunk: '0', code: '385', length: 0 },
  SI: { trunk: '0', code: '386', length: 0 },
  SK: { trunk: '0', code: '421', length: 0 },
  UA: { trunk: '0', code: '380', length: 0 },
  MD: { trunk: '0', code: '373', length: 0 },

  // Latin America.
  VE: { trunk: '0', code: '58', length: 0 },
  PE: { trunk: '0', code: '51', length: 0 },
});

/**
 * First Unicode code point of each supported block of ten decimal digits.
 */
const DIGIT_BLOCKS: readonly number[] = [
  0x0660, // Arabic-Indic
  0x06f0, // Extended Arabic-Indic (Persian, Urdu)
  0x0966, // Devanagari
  0x09e6, // Bengali
  0x0e50, // Thai
  0x0ed0, // Lao
  0x1040, // Myanmar
  0x17e0, // Khmer
  0xff10, // Full-width
];

/**
 * Returns true if `value` is in strict E.164 format (`^\+[1-9][0-9]{6,14}$`).
 */
export function isE164(value: string): boolean {
  return STRICT_E164_PATTERN.test(value);
}

/**
 * Transliterates supported non-ASCII decimal digits and full-width plus (`U+FF0B`)
 * to ASCII equivalents.
 */
function transliterateDigits(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i += 1) {
    const code = input.charCodeAt(i);
    if (code < 0x80) {
      out += input[i]!;
      continue;
    }
    if (code === 0xff0b) {
      out += '+';
      continue;
    }
    let mapped: string | undefined;
    for (let b = 0; b < DIGIT_BLOCKS.length; b += 1) {
      const zero = DIGIT_BLOCKS[b]!;
      if (code >= zero && code <= zero + 9) {
        mapped = String.fromCharCode(0x30 + (code - zero));
        break;
      }
    }
    out += mapped ?? input[i]!;
  }
  return out;
}

function isValidNational(code: string, national: string, length: number): boolean {
  if (national.length !== length || national[0] === '0') {
    return false;
  }
  if (code === '1') {
    const first = national.charCodeAt(0);
    const fourth = national.charCodeAt(3);
    return first >= 0x32 && fourth >= 0x32;
  }
  return true;
}

function applyTrunkRule(digits: string, iso: string): string | undefined {
  const rule = TRUNK_RULES[iso];
  if (!rule) {
    return undefined;
  }
  if (!digits.startsWith(rule.trunk)) {
    return undefined;
  }
  const national = digits.slice(rule.trunk.length);
  if (national === '' || (rule.length > 0 && national.length !== rule.length)) {
    return undefined;
  }
  return `+${rule.code}${national}`;
}

function readNationalNumber(digits: string, iso: string): string {
  const withTrunk = applyTrunkRule(digits, iso);
  if (withTrunk !== undefined) {
    return withTrunk;
  }
  const codes = CALLING_CODES_BY_COUNTRY[iso] ?? [];
  for (const code of codes) {
    const length = NATIONAL_LENGTHS[code] ?? 0;
    if (digits.startsWith(code)) {
      const national = digits.slice(code.length);
      if (length === 0 || isValidNational(code, national, length)) {
        return `+${digits}`;
      }
    }
  }
  // A national number without trunk prefix, for a country whose numbers all
  // share one fixed length.
  for (const code of codes) {
    const length = NATIONAL_LENGTHS[code] ?? 0;
    if (length > 0 && isValidNational(code, digits, length)) {
      return `+${code}${digits}`;
    }
  }
  return '';
}

/**
 * Dependency-free phone normalizer with full parity across PanoptID SDKs.
 *
 * Understands international `+` and `00` prefixes, `(0)` trunk markers, 9 non-ASCII
 * decimal digit scripts + full-width `+`, 65 national trunk rules, and 29 fixed-length
 * national numbering rules. Never guesses a foreign calling code when a country hint
 * is known.
 */
export class DefaultPhoneNormalizer implements PhoneNormalizer {
  normalizePhone(raw: string, defaultCountryIso?: string): string | undefined {
    if (typeof raw !== 'string') {
      return undefined;
    }
    let value = transliterateDigits(raw);
    if (INTERNATIONAL_PATTERN.test(value)) {
      value = value.replace(TRUNK_MARKER_PATTERN, '');
    }

    let digits = '';
    for (let i = 0; i < value.length; i += 1) {
      const ch = value[i]!;
      const code = value.charCodeAt(i);
      if (ch === '+' || (code >= 0x30 && code <= 0x39)) {
        digits += ch;
      }
    }

    let candidate: string;
    if (digits.startsWith('+')) {
      candidate = digits;
    } else if (digits.startsWith('00')) {
      candidate = `+${digits.slice(2)}`;
    } else {
      const iso = parseCountryIso(defaultCountryIso);
      const codes = iso ? CALLING_CODES_BY_COUNTRY[iso] : undefined;
      if (iso && codes && codes.length > 0) {
        candidate = readNationalNumber(digits, iso);
      } else {
        candidate = `+${digits}`;
      }
    }

    return isE164(candidate) ? candidate : undefined;
  }
}
