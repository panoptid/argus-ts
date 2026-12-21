export {
  CALLING_CODES_BY_COUNTRY,
  E164_THREE_DIGIT,
  E164_TWO_DIGIT,
  HIDDEN_PHONE_DIGITS,
  NANP_NON_US,
  UK_CROWN_DEPENDENCY,
  countryIsoFromPhonePrefix,
  safePhonePrefix,
} from './dialCodeMap.js';
export {
  DefaultPhoneNormalizer,
  NATIONAL_LENGTHS,
  TRUNK_RULES,
  isE164,
  type PhoneNormalizer,
  type TrunkRule,
} from './normalizer.js';
