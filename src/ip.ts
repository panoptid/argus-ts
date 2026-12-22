import { isIP } from 'node:net';

const DECIMAL_OCTET = /^(?:0|[1-9][0-9]{0,2})$/;
const HEX_GROUP = /^[0-9a-fA-F]{1,4}$/;

function parseIPv4Octets(text: string): [number, number, number, number] | undefined {
  const parts = text.split('.');
  if (parts.length !== 4) {
    return undefined;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!DECIMAL_OCTET.test(part)) {
      return undefined;
    }
    const n = Number(part);
    if (n < 0 || n > 255) {
      return undefined;
    }
    octets.push(n);
  }
  return [octets[0]!, octets[1]!, octets[2]!, octets[3]!];
}

function parseIPv6Groups(text: string): number[] | undefined {
  if (!text.includes(':')) {
    return undefined;
  }
  const doubleColonIndex = text.indexOf('::');
  if (doubleColonIndex !== -1 && text.indexOf('::', doubleColonIndex + 2) !== -1) {
    // At most one "::" compression is valid.
    return undefined;
  }

  const parseSide = (side: string, allowIPv4Tail: boolean): number[] | undefined => {
    if (side === '') {
      return [];
    }
    const rawParts = side.split(':');
    const groups: number[] = [];
    for (let i = 0; i < rawParts.length; i += 1) {
      const part = rawParts[i]!;
      if (part === '') {
        return undefined;
      }
      if (allowIPv4Tail && i === rawParts.length - 1 && part.includes('.')) {
        const octets = parseIPv4Octets(part);
        if (!octets) {
          return undefined;
        }
        groups.push((octets[0] << 8) | octets[1]);
        groups.push((octets[2] << 8) | octets[3]);
      } else {
        if (!HEX_GROUP.test(part)) {
          return undefined;
        }
        groups.push(parseInt(part, 16));
      }
    }
    return groups;
  };

  if (doubleColonIndex === -1) {
    const groups = parseSide(text, true);
    if (!groups || groups.length !== 8) {
      return undefined;
    }
    return groups;
  }

  const leftStr = text.slice(0, doubleColonIndex);
  const rightStr = text.slice(doubleColonIndex + 2);
  const left = parseSide(leftStr, false);
  const right = parseSide(rightStr, true);
  if (!left || !right) {
    return undefined;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) {
    return undefined;
  }
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function formatCanonicalIPv6(groups: readonly number[]): string {
  // Unmap IPv4-mapped IPv6 addresses (e.g. ::ffff:198.51.100.10) to plain IPv4,
  // matching canonical IP representation across PanoptID SDKs.
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    const hi = groups[6]!;
    const lo = groups[7]!;
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }

  // RFC 5952: compress the longest run of >= 2 zero groups (first wins ties).
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    bestStart = -1;
    bestLen = 0;
  }

  const parts: string[] = [];
  for (let i = 0; i < 8; i += 1) {
    if (i === bestStart) {
      parts.push('::');
      i += bestLen - 1;
      continue;
    }
    const hex = groups[i]!.toString(16);
    if (parts.length > 0 && !parts[parts.length - 1]!.endsWith(':')) {
      parts.push(':');
    }
    parts.push(hex);
  }
  return parts.join('');
}

/**
 * Validates and canonicalizes an IPv4 or IPv6 address for wire transmission.
 *
 * Rejects ports (`203.0.113.42:80`), brackets (`[::1]`), IPv6 zones (`fe80::1%eth0`),
 * CIDR suffixes (`203.0.113.42/24`), leading-zero IPv4 octets, hostnames, and path
 * traversal tokens. IPv4-mapped IPv6 addresses are unmapped to IPv4.
 */
export function parseCanonicalIp(raw: string): string | undefined {
  if (typeof raw !== 'string') {
    return undefined;
  }
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed.length > 64) {
    return undefined;
  }
  if (/[%/[\]\s?#\\]/.test(trimmed)) {
    return undefined;
  }

  if (!trimmed.includes(':')) {
    const octets = parseIPv4Octets(trimmed);
    if (!octets) {
      return undefined;
    }
    const canonical = `${octets[0]}.${octets[1]}.${octets[2]}.${octets[3]}`;
    return isIP(canonical) === 4 ? canonical : undefined;
  }

  const groups = parseIPv6Groups(trimmed);
  if (!groups) {
    return undefined;
  }
  const canonical = formatCanonicalIPv6(groups);
  return isIP(canonical) !== 0 ? canonical : undefined;
}
