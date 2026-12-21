import { clampPrefixDigits, MIN_PHONE_PREFIX_DIGITS } from '../config.js';

/**
 * Number of trailing digits of an E.164 phone number that are never sent in `phone_prefix`.
 */
export const HIDDEN_PHONE_DIGITS = 4;

const STRICT_E164_PATTERN = /^\+[1-9][0-9]{6,14}$/;
const PHONE_PREFIX_PATTERN = /^\+[1-9][0-9]{1,6}$/;

/**
 * Unambiguous 2-digit ITU-T E.164 calling prefixes mapped to ISO 3166-1 alpha-2,
 * including the +7 split between Kazakhstan (+76, +77) and Russia (+70..+75, +78..+79).
 *
 * Kept identical to the Argus server and all other PanoptID SDKs (54 entries).
 */
export const E164_TWO_DIGIT: Readonly<Record<string, string>> = Object.freeze({
  '20': 'EG', '27': 'ZA',
  '30': 'GR', '31': 'NL', '32': 'BE', '33': 'FR', '34': 'ES', '36': 'HU', '39': 'IT',
  '40': 'RO', '41': 'CH', '43': 'AT', '44': 'GB', '45': 'DK', '46': 'SE', '47': 'NO', '48': 'PL', '49': 'DE',
  '51': 'PE', '52': 'MX', '53': 'CU', '54': 'AR', '55': 'BR', '56': 'CL', '57': 'CO', '58': 'VE',
  '60': 'MY', '61': 'AU', '62': 'ID', '63': 'PH', '64': 'NZ', '65': 'SG', '66': 'TH',
  '70': 'RU', '71': 'RU', '72': 'RU', '73': 'RU', '74': 'RU', '75': 'RU', '76': 'KZ', '77': 'KZ', '78': 'RU', '79': 'RU',
  '81': 'JP', '82': 'KR', '84': 'VN', '86': 'CN',
  '90': 'TR', '91': 'IN', '92': 'PK', '93': 'AF', '94': 'LK', '95': 'MM', '98': 'IR',
});

/**
 * 3-digit ITU-T E.164 calling codes mapped to ISO 3166-1 alpha-2 (161 entries).
 */
export const E164_THREE_DIGIT: Readonly<Record<string, string>> = Object.freeze({
  '211': 'SS', '212': 'MA', '213': 'DZ', '216': 'TN', '218': 'LY',
  '220': 'GM', '221': 'SN', '222': 'MR', '223': 'ML', '224': 'GN', '225': 'CI', '226': 'BF', '227': 'NE', '228': 'TG', '229': 'BJ',
  '230': 'MU', '231': 'LR', '232': 'SL', '233': 'GH', '234': 'NG', '235': 'TD', '236': 'CF', '237': 'CM', '238': 'CV', '239': 'ST',
  '240': 'GQ', '241': 'GA', '242': 'CG', '243': 'CD', '244': 'AO', '245': 'GW', '246': 'IO', '247': 'SH', '248': 'SC', '249': 'SD',
  '250': 'RW', '251': 'ET', '252': 'SO', '253': 'DJ', '254': 'KE', '255': 'TZ', '256': 'UG', '257': 'BI', '258': 'MZ',
  '260': 'ZM', '261': 'MG', '262': 'RE', '263': 'ZW', '264': 'NA', '265': 'MW', '266': 'LS', '267': 'BW', '268': 'SZ', '269': 'KM',
  '290': 'SH', '291': 'ER', '297': 'AW', '298': 'FO', '299': 'GL',

  '350': 'GI', '351': 'PT', '352': 'LU', '353': 'IE', '354': 'IS', '355': 'AL', '356': 'MT', '357': 'CY', '358': 'FI', '359': 'BG',
  '370': 'LT', '371': 'LV', '372': 'EE', '373': 'MD', '374': 'AM', '375': 'BY', '376': 'AD', '377': 'MC', '378': 'SM', '379': 'VA',
  '380': 'UA', '381': 'RS', '382': 'ME', '383': 'XK', '385': 'HR', '386': 'SI', '387': 'BA', '389': 'MK',
  '420': 'CZ', '421': 'SK', '423': 'LI',

  '500': 'FK', '501': 'BZ', '502': 'GT', '503': 'SV', '504': 'HN', '505': 'NI', '506': 'CR', '507': 'PA', '508': 'PM', '509': 'HT',
  '590': 'GP', '591': 'BO', '592': 'GY', '593': 'EC', '594': 'GF', '595': 'PY', '596': 'MQ', '597': 'SR', '598': 'UY', '599': 'CW',

  '670': 'TL', '672': 'NF', '673': 'BN', '674': 'NR', '675': 'PG', '676': 'TO', '677': 'SB', '678': 'VU', '679': 'FJ',
  '680': 'PW', '681': 'WF', '682': 'CK', '683': 'NU', '685': 'WS', '686': 'KI', '687': 'NC', '688': 'TV', '689': 'PF',
  '690': 'TK', '691': 'FM', '692': 'MH',

  '850': 'KP', '852': 'HK', '853': 'MO', '855': 'KH', '856': 'LA',
  '880': 'BD', '886': 'TW',

  '960': 'MV', '961': 'LB', '962': 'JO', '963': 'SY', '964': 'IQ', '965': 'KW', '966': 'SA', '967': 'YE', '968': 'OM',
  '970': 'PS', '971': 'AE', '972': 'IL', '973': 'BH', '974': 'QA', '975': 'BT', '976': 'MN', '977': 'NP',
  '992': 'TJ', '993': 'TM', '994': 'AZ', '995': 'GE', '996': 'KG', '998': 'UZ',
});

/**
 * Unambiguous 6-digit +44 prefixes exclusively assigned by Ofcom to the
 * British Crown Dependencies (Guernsey, Jersey, Isle of Man) (11 entries).
 */
export const UK_CROWN_DEPENDENCY: Readonly<Record<string, string>> = Object.freeze({
  // Guernsey (GG)
  '441481': 'GG', '447781': 'GG', '447839': 'GG',
  // Jersey (JE)
  '441534': 'JE', '447509': 'JE', '447797': 'JE', '447829': 'JE', '447937': 'JE',
  // Isle of Man (IM)
  '441624': 'IM', '447624': 'IM', '447924': 'IM',
});

/**
 * 4-digit NANP prefixes ("1" + 3-digit NPA) assigned to non-US countries and territories.
 * All other valid 1[2-9]XX prefixes resolve to "US" (84 entries).
 */
export const NANP_NON_US: Readonly<Record<string, string>> = Object.freeze({
  // Canada
  '1204': 'CA', '1226': 'CA', '1236': 'CA', '1249': 'CA', '1250': 'CA', '1257': 'CA', '1263': 'CA', '1289': 'CA',
  '1306': 'CA', '1343': 'CA', '1354': 'CA', '1365': 'CA', '1367': 'CA', '1368': 'CA', '1382': 'CA', '1387': 'CA',
  '1403': 'CA', '1416': 'CA', '1418': 'CA', '1428': 'CA', '1431': 'CA', '1437': 'CA', '1438': 'CA',
  '1450': 'CA', '1468': 'CA', '1474': 'CA', '1506': 'CA', '1514': 'CA', '1519': 'CA', '1548': 'CA',
  '1579': 'CA', '1581': 'CA', '1584': 'CA', '1587': 'CA', '1604': 'CA', '1613': 'CA', '1639': 'CA',
  '1647': 'CA', '1672': 'CA', '1683': 'CA', '1705': 'CA', '1709': 'CA', '1742': 'CA', '1753': 'CA',
  '1778': 'CA', '1780': 'CA', '1782': 'CA', '1807': 'CA', '1819': 'CA', '1825': 'CA', '1851': 'CA', '1867': 'CA',
  '1873': 'CA', '1879': 'CA', '1902': 'CA', '1905': 'CA', '1942': 'CA',

  // Caribbean & Pacific NANP countries/territories
  '1242': 'BS', '1246': 'BB', '1264': 'AI', '1268': 'AG', '1284': 'VG',
  '1340': 'VI', '1345': 'KY', '1441': 'BM', '1473': 'GD', '1649': 'TC',
  '1658': 'JM', '1664': 'MS', '1670': 'MP', '1671': 'GU', '1684': 'AS',
  '1721': 'SX', '1758': 'LC', '1767': 'DM', '1784': 'VC', '1787': 'PR',
  '1809': 'DO', '1829': 'DO', '1849': 'DO', '1868': 'TT', '1869': 'KN',
  '1876': 'JM', '1939': 'PR',
});

function buildCallingCodesByCountry(): Readonly<Record<string, readonly string[]>> {
  const map = new Map<string, Set<string>>();
  const add = (iso: string, code: string): void => {
    let set = map.get(iso);
    if (!set) {
      set = new Set<string>();
      map.set(iso, set);
    }
    set.add(code);
  };

  for (const [prefix, iso] of Object.entries(E164_TWO_DIGIT)) {
    const code = prefix[0] === '7' ? '7' : prefix;
    add(iso, code);
  }
  for (const [code, iso] of Object.entries(E164_THREE_DIGIT)) {
    add(iso, code);
  }
  add('US', '1');
  for (const iso of Object.values(NANP_NON_US)) {
    add(iso, '1');
  }
  for (const iso of Object.values(UK_CROWN_DEPENDENCY)) {
    add(iso, '44');
  }

  const out: Record<string, readonly string[]> = {};
  for (const [iso, set] of map.entries()) {
    out[iso] = Object.freeze(Array.from(set).sort());
  }
  return Object.freeze(out);
}

/**
 * Calling codes indexed by ISO 3166-1 alpha-2 country code, derived directly from the
 * authoritative prefix tables above.
 */
export const CALLING_CODES_BY_COUNTRY: Readonly<Record<string, readonly string[]>> = buildCallingCodesByCountry();

/**
 * Derives an ISO 3166-1 alpha-2 country code from an E.164 number or k-anonymous
 * `phone_prefix` (e.g. `"+62812"` -> `"ID"`, `"+77086"` -> `"KZ"`, `"+18095"` -> `"DO"`).
 *
 * Returns `undefined` when the prefix is invalid, unknown, or too short to disambiguate
 * a shared numbering zone such as NANP (`+1`).
 */
export function countryIsoFromPhonePrefix(phonePrefix: string): string | undefined {
  if (typeof phonePrefix !== 'string') {
    return undefined;
  }
  const s = phonePrefix.trim();
  if (s.length < 3 || s[0] !== '+') {
    return undefined;
  }
  const digits = s.slice(1);
  for (let i = 0; i < digits.length; i += 1) {
    const c = digits.charCodeAt(i);
    if (c < 0x30 || c > 0x39) {
      return undefined;
    }
  }

  if (digits[0] === '1') {
    if (digits.length < 4) {
      return undefined;
    }
    const nanpIso = NANP_NON_US[digits.slice(0, 4)];
    if (nanpIso !== undefined) {
      return nanpIso;
    }
    const second = digits.charCodeAt(1);
    if (second >= 0x32 && second <= 0x39) {
      return 'US';
    }
    return undefined;
  }

  if (digits.length >= 6) {
    const crownIso = UK_CROWN_DEPENDENCY[digits.slice(0, 6)];
    if (crownIso !== undefined) {
      return crownIso;
    }
  }
  const twoDigitIso = E164_TWO_DIGIT[digits.slice(0, 2)];
  if (twoDigitIso !== undefined) {
    return twoDigitIso;
  }
  if (digits.length >= 3) {
    const threeDigitIso = E164_THREE_DIGIT[digits.slice(0, 3)];
    if (threeDigitIso !== undefined) {
      return threeDigitIso;
    }
  }
  return undefined;
}

/**
 * Returns `"+"` followed by the first leading digits of a strict E.164 phone number,
 * enforcing both the `2..7` API range and hiding at least the last 4 digits.
 *
 * Returns `undefined` when `e164` is not strict E.164 or fewer than 2 digits would remain.
 */
export function safePhonePrefix(e164: string, configuredDigits = 5): string | undefined {
  if (typeof e164 !== 'string' || !STRICT_E164_PATTERN.test(e164)) {
    return undefined;
  }
  const clamped = clampPrefixDigits(configuredDigits);
  const digitCount = e164.length - 1;
  const n = Math.min(clamped, digitCount - HIDDEN_PHONE_DIGITS);
  if (n < MIN_PHONE_PREFIX_DIGITS) {
    return undefined;
  }
  const prefix = e164.slice(0, 1 + n);
  return PHONE_PREFIX_PATTERN.test(prefix) ? prefix : undefined;
}
