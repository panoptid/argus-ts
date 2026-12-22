import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CALLING_CODES_BY_COUNTRY,
  DefaultPhoneNormalizer,
  E164_THREE_DIGIT,
  E164_TWO_DIGIT,
  NANP_NON_US,
  NATIONAL_LENGTHS,
  TRUNK_RULES,
  UK_CROWN_DEPENDENCY,
  countryIsoFromPhonePrefix,
  isE164,
  safePhonePrefix,
} from '../src/index.js';

test('DialCodeMap contains all 310 exact prefix entries, 29 national lengths, and 65 trunk rules', () => {
  const tables: readonly [string, Readonly<Record<string, string>>, number, number][] = [
    ['E164_TWO_DIGIT', E164_TWO_DIGIT, 54, 2],
    ['E164_THREE_DIGIT', E164_THREE_DIGIT, 161, 3],
    ['UK_CROWN_DEPENDENCY', UK_CROWN_DEPENDENCY, 11, 6],
    ['NANP_NON_US', NANP_NON_US, 84, 4],
  ];

  let total = 0;
  for (const [name, table, expectedCount, expectedKeyLength] of tables) {
    const entries = Object.entries(table);
    assert.equal(entries.length, expectedCount, `${name} count`);
    total += entries.length;
    for (const [key, iso] of entries) {
      assert.equal(key.length, expectedKeyLength, `${name}[${key}] key length`);
      assert.match(key, /^[0-9]+$/, `${name}[${key}] digits only`);
      assert.match(iso, /^[A-Z]{2}$/, `${name}[${key}] = ${iso}`);
    }
  }
  assert.equal(total, 310);
  assert.equal(Object.keys(NATIONAL_LENGTHS).length, 29);
  assert.equal(Object.keys(TRUNK_RULES).length, 65);
});

test('CALLING_CODES_BY_COUNTRY matches authoritative dial code tables', () => {
  const cases: Record<string, string> = {
    RU: '7',
    KZ: '7',
    US: '1',
    CA: '1',
    JM: '1',
    GB: '44',
    GG: '44',
    ID: '62',
    KH: '855',
    SH: '247,290',
  };
  for (const [iso, expected] of Object.entries(cases)) {
    assert.equal((CALLING_CODES_BY_COUNTRY[iso] ?? []).join(','), expected, `callingCodes[${iso}]`);
  }
  for (const code of Object.keys(NATIONAL_LENGTHS)) {
    const resolved = countryIsoFromPhonePrefix(`+${code}2000`);
    assert.ok(resolved !== undefined || code === '1', `national length code ${code} must exist in dial map`);
  }
});

test('countryIsoFromPhonePrefix resolves representative prefixes and shared zones accurately', () => {
  const cases: Record<string, string | undefined> = {
    '+62812': 'ID', '+35988': 'BG', '+60123': 'MY', '+99450': 'AZ', '+99559': 'GE', '+99290': 'TJ',
    '+66812': 'TH', '+37491': 'AM', '+63917': 'PH', '+51987': 'PE', '+57300': 'CO', '+54911': 'AR',
    '+55119': 'BR', '+88017': 'BD', '+90532': 'TR', '+84912': 'VN', '+99655': 'KG', '+27821': 'ZA',
    '+37529': 'BY', '+85512': 'KH', '+85620': 'LA', '+25571': 'TZ', '+67855': 'VU', '+99890': 'UZ',
    '+95979': 'MM', '+67077': 'TL', '+98912': 'IR', '+49151': 'DE', '+33612': 'FR', '+23480': 'NG',
    '+38050': 'UA', '+24712': 'SH',
    // +7 split between KZ and RU
    '+77086': 'KZ', '+76012': 'KZ', '+79165': 'RU', '+74951': 'RU',
    // +1 NANP
    '+12125': 'US', '+14155': 'US', '+14165': 'CA', '+16045': 'CA', '+12575': 'CA', '+13875': 'CA',
    '+18515': 'CA', '+18765': 'JM', '+17875': 'PR', '+18095': 'DO', '+18295': 'DO', '+18495': 'DO',
    '+14': undefined, '+180': undefined, '+10125': undefined,
    // +44 UK & Crown Dependencies
    '+44770': 'GB', '+441481': 'GG', '+447781': 'GG', '+441534': 'JE', '+447797': 'JE',
    '+441624': 'IM', '+447624': 'IM',
    // Invalid or unassigned
    '': undefined, '62812': undefined, '+62abc': undefined, '+7': undefined, '+99912': undefined,
  };

  for (const [prefix, want] of Object.entries(cases)) {
    assert.equal(countryIsoFromPhonePrefix(prefix), want, `prefix=${prefix}`);
  }
});

test('DefaultPhoneNormalizer matches Go/PHP parity including never-guess-foreign and 9 non-ASCII scripts', () => {
  const normalizer = new DefaultPhoneNormalizer();
  const cases: readonly [string, string, string | undefined, string | undefined][] = [
    ['E.164', '+6281200000123', undefined, '+6281200000123'],
    ['punctuation', '+62 812-0000-0123', undefined, '+6281200000123'],
    ['dots', '+62.812.0000.0123', undefined, '+6281200000123'],
    ['international ignores country', '+6281200000123', 'RU', '+6281200000123'],
    ['00 prefix', '0062 812 0000 0123', undefined, '+6281200000123'],
    ['00 prefix ignores country', '0062 812 0000 0123', 'RU', '+6281200000123'],
    ['bracketed trunk zero', '+44 (0) 7700 900123', undefined, '+447700900123'],
    ['ASCII whitespace in trunk marker stripped', '+44 ( \t0\r\n ) 20 7946 0958', undefined, '+442079460958'],
    ['NBSP in trunk marker preserved (ASCII whitespace only)', '+44 (\u00a00\u00a0) 20 7946 0958', undefined, '+4402079460958'],
    ['digits only are international without country', '6281200000123', undefined, '+6281200000123'],
    ['NANP', '+1 (202) 555-0100', undefined, '+12025550100'],

    ['RU trunk 8', '8 (900) 000-01-23', 'RU', '+79000000123'],
    ['KZ trunk 8', '8 700 000 01 23', 'KZ', '+77000000123'],
    ['lower-case country', '8 (900) 000-01-23', 'ru', '+79000000123'],
    ['8 without country is left alone', '89000000123', undefined, '+89000000123'],
    ['8 with another country is not guessed', '89000000123', 'VN', undefined],
    ['Vietnam is not rewritten to +7', '84912345678', undefined, '+84912345678'],
    ['Cambodia is not rewritten to +7', '85512345678', 'KH', '+85512345678'],
    ['China is not rewritten to +7', '8613800000123', 'CN', '+8613800000123'],
    ['RU ten digits without trunk', '8900000012', 'RU', '+78900000012'],
    ['RU already international', '79000000123', 'RU', '+79000000123'],
    ['RU national number is not India', '916 123 45 67', 'RU', '+79161234567'],
    ['KZ national number without trunk', '700 000 01 23', 'KZ', '+77000000123'],
    ['RU too short', '916 123 45', 'RU', undefined],
    ['RU foreign international not guessed', '6281200000123', 'RU', undefined],

    ['Indonesia', '0812-0000-0123', 'ID', '+6281200000123'],
    ['Vietnam', '0912 345 678', 'VN', '+84912345678'],
    ['Cambodia', '012 345 678', 'KH', '+85512345678'],
    ['Philippines', '0917 123 4567', 'PH', '+639171234567'],
    ['Bangladesh', '01712-345678', 'BD', '+8801712345678'],
    ['Iran', '0912 000 0123', 'IR', '+989120000123'],
    ['Nigeria', '0803 000 0123', 'NG', '+2348030000123'],
    ['United Kingdom', '07700 900123', 'GB', '+447700900123'],
    ['Belarus trunk 80', '8 029 000-01-23', 'BY', '+375290000123'],
    ['national format needs country', '08120000123', undefined, undefined],
    ['US national number is not Egypt', '(202) 555-0100', 'US', '+12025550100'],
    ['US with calling code', '1 202 555 0100', 'US', '+12025550100'],
    ['US area code cannot start with 1', '1025550100', 'US', undefined],
    ['US exchange cannot start with 1', '2021550100', 'US', undefined],
    ['US calling code + invalid area code', '11025550100', 'US', undefined],
    ['US too short', '202 555 010', 'US', undefined],
    ['Canada national number', '416 555 0100', 'CA', '+14165550100'],
    ['NANP other country with 1', '1 416 555 0100', 'US', '+14165550100'],
    ['India national', '98765 43210', 'IN', '+919876543210'],
    ['India national starting with 91', '91234 56789', 'IN', '+919123456789'],
    ['India with calling code', '91 98765 43210', 'IN', '+919876543210'],
    ['Iran national starting with 998', '9981234567', 'IR', '+989981234567'],
    ['Turkey national without trunk', '5320000123', 'TR', '+905320000123'],
    ['Belarus national without trunk', '29 000 01 23', 'BY', '+375290000123'],
    ['Belarus with calling code', '375 29 000 01 23', 'BY', '+375290000123'],
    ['Spain national is not Australia', '612 345 678', 'ES', '+34612345678'],
    ['Spain wrong length', '6123 4567', 'ES', undefined],
    ['Indonesia with calling code', '62 812 0000 0123', 'ID', '+6281200000123'],
    ['Indonesia without trunk is not Japan', '812 0000 0123', 'ID', undefined],
    ['foreign number without plus not guessed', '84912345678', 'ID', undefined],
    ['two calling codes (Ascension)', '2471234', 'SH', '+2471234'],
    ['two calling codes (Saint Helena)', '2901234', 'SH', '+2901234'],
    ['unknown table ISO reads as international', '2025550100', 'AQ', '+2025550100'],
    ['placeholder ZZ reads as international', '2025550100', 'ZZ', '+2025550100'],
    ['malformed country reads as international', '6281200000123', 'IDN', '+6281200000123'],

    // All 9 non-ASCII digit blocks + full-width plus
    ['Persian digits', '\u06f0\u06f9\u06f1\u06f2 \u06f0\u06f0\u06f0 \u06f0\u06f1\u06f2\u06f3', 'IR', '+989120000123'],
    ['Arabic digits', '+\u0662\u0660\u0661\u0660\u0660\u0660\u0660\u0660\u0661\u0662\u0663\u0664', undefined, '+201000001234'],
    ['Bengali digits', '\u09e6\u09e7\u09ed\u09e7\u09e8-\u09e9\u09ea\u09eb\u09ec\u09ed\u09ee', 'BD', '+8801712345678'],
    ['Thai digits', '\u0e50\u0e58\u0e51 \u0e50\u0e50\u0e50 \u0e50\u0e51\u0e52\u0e53', 'TH', '+66810000123'],
    ['Myanmar digits', '\u1040\u1049 \u1041\u1042\u1043\u1044 \u1045\u1046\u1047\u1048', 'MM', '+95912345678'],
    ['Khmer digits', '\u17e0\u17e1\u17e2 \u17e3\u17e4\u17e5 \u17e6\u17e7\u17e8', 'KH', '+85512345678'],
    ['Lao digits', '\u0ed0\u0ed2\u0ed0 \u0ed5\u0ed5\u0ed5\u0ed5 \u0ed0\u0ed1\u0ed2\u0ed3', 'LA', '+8562055550123'],
    ['Devanagari digits', '\u0966\u096f\u096e\u096d\u096c\u096b \u096a\u0969\u0968\u0967\u0966', 'IN', '+919876543210'],
    ['Full-width digits + plus', '\uff0b\uff11\uff12\uff10\uff12\uff15\uff15\uff15\uff10\uff11\uff10\uff10', undefined, '+12025550100'],

    // Invalid inputs
    ['empty', '', undefined, undefined],
    ['blank', '  \t ', 'RU', undefined],
    ['letters', 'not a phone', 'RU', undefined],
    ['too short', '+12345', undefined, undefined],
    ['too long', '+1234567890123456', undefined, undefined],
    ['zero after plus', '+0812000012', undefined, undefined],
    ['plus only', '+', undefined, undefined],
    ['double zero only', '00', undefined, undefined],
    ['two pluses', '++6281200000123', undefined, undefined],
    ['plus inside', '+62+81200000123', undefined, undefined],
  ];

  for (const [name, raw, country, want] of cases) {
    const got = normalizer.normalizePhone(raw, country);
    assert.equal(got, want, `${name}: normalizePhone(${JSON.stringify(raw)}, ${JSON.stringify(country)})`);
    if (got !== undefined) {
      assert.equal(isE164(got), true, `${name}: result must be strict E.164`);
      assert.equal(normalizer.normalizePhone(got, country), got, `${name}: must be idempotent`);
    }
  }
});

test('safePhonePrefix clamps 2..7 and always hides at least 4 trailing digits', () => {
  assert.equal(safePhonePrefix('+6281200000123', -3), '+62812'); // <= 0 falls back to default 5
  assert.equal(safePhonePrefix('+6281200000123', 1), '+62');
  assert.equal(safePhonePrefix('+6281200000123', 2), '+62');
  assert.equal(safePhonePrefix('+6281200000123', 5), '+62812');
  assert.equal(safePhonePrefix('+6281200000123', 7), '+6281200');
  assert.equal(safePhonePrefix('+6281200000123', 99), '+6281200');

  // Short E.164 numbers still hide at least 4 trailing digits.
  assert.equal(safePhonePrefix('+6831234', 7), '+683');
  assert.equal(safePhonePrefix('+6831234', 5), '+683');
  assert.equal(safePhonePrefix('+6831234', 2), '+68');
  assert.equal(safePhonePrefix('+12345678', 7), '+1234');
  assert.equal(safePhonePrefix('+1234567890', 7), '+123456');
  assert.equal(safePhonePrefix('+12345678901', 7), '+1234567');

  for (const bad of ['', '+', '6281200000123', '+0812000012', '+62812', '+62812000001234567']) {
    assert.equal(safePhonePrefix(bad, 5), undefined, `bad=${JSON.stringify(bad)}`);
  }
});
