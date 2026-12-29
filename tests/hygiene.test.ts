import assert from 'node:assert/strict';
import fs from 'node:fs';
import { isIP } from 'node:net';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

const IGNORED_DIRS = new Set(['node_modules', '.git', 'dist', '.test-dist']);
const IGNORED_FILES = new Set(['pnpm-lock.yaml']);

const IPV4_REGEX = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
const IPV6_REGEX = /[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){1,6}:(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{0,4})/gi;
const URL_REGEX = /\b(?:https?|ftp):\/\/[^\s"'<>`\\)]+/g;
const HOME_PATH_REGEX = /(?:^|[\s"'=(`])\/(?:root|home|Users)\//;
const PRIVATE_KEY_REGEX = /-----BEGIN [A-Z ]*PRIVATE/;
const UNSCOPED_NPX_DOCTOR_REGEX = /\bnpx\s+(?:(?:--yes|-y)\s+)?argus-doctor\b/;

const ALLOWED_HOSTS = new Set([
  'api.panoptid.online',
  'panoptid.online',
  'github.com',
  'www.npmjs.com',
  'npmjs.com',
  'nodejs.org',
  'bun.sh',
  'img.shields.io',
  'keepachangelog.com',
  'semver.org',
  'localhost',
]);

function isAllowedDocIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true; // Not an actual IPv4 address (e.g. version string).
  }
  const [a, b, c, d] = parts as [number, number, number, number];
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 10) return true; // 10.0.0.0/8 RFC 1918 doc example
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 RFC 5737
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 RFC 5737
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 RFC 5737
  if (a === 8 && b === 8 && c === 8 && d === 8) return true; // 8.8.8.8 argus-doctor probe IP
  return false;
}

function isAllowedDocIpv6(ip: string): boolean {
  const lower = ip.toLowerCase().split('%')[0]!;
  if (isIP(lower) !== 6) {
    return true;
  }
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('fe80:')) return true;
  if (lower.startsWith('2001:db8:') || lower.startsWith('2001:0db8:')) return true;
  if (lower.startsWith('::ffff:')) {
    const tail = lower.slice('::ffff:'.length);
    if (isIP(tail) === 4) {
      return isAllowedDocIpv4(tail);
    }
  }
  return false;
}

function walkFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) {
        continue;
      }
      if (entry.name.startsWith('.') && entry.name !== '.github') {
        continue;
      }
      walkFiles(fullPath, out);
    } else if (entry.isFile()) {
      if (IGNORED_FILES.has(entry.name)) {
        continue;
      }
      out.push(fullPath);
    }
  }
  return out;
}

test('repository hygiene: no private paths, no non-doc IPs, no private keys, allowed URLs only', () => {
  const files = walkFiles(REPO_ROOT);
  assert.ok(files.length >= 15, `expected >= 15 scanned files, got ${files.length}`);

  for (const fullPath of files) {
    const rel = path.relative(REPO_ROOT, fullPath);
    const raw = fs.readFileSync(fullPath);
    if (raw.includes(0)) {
      continue;
    }
    const text = raw.toString('utf8');

    const homeMatch = HOME_PATH_REGEX.exec(text);
    assert.equal(homeMatch, null, `${rel} contains private home path: ${homeMatch?.[0]}`);
    assert.equal(PRIVATE_KEY_REGEX.test(text), false, `${rel} contains private key marker`);
    assert.equal(
      UNSCOPED_NPX_DOCTOR_REGEX.test(text),
      false,
      `${rel} uses an unscoped npx invocation of argus-doctor; specify --package=@panoptid/argus`,
    );

    for (const match of text.matchAll(IPV4_REGEX)) {
      const candidate = match[0];
      if (isIP(candidate) === 4) {
        assert.equal(isAllowedDocIpv4(candidate), true, `${rel} contains non-documentary IPv4 ${candidate}`);
      }
    }

    for (const match of text.matchAll(IPV6_REGEX)) {
      const candidate = match[0];
      assert.equal(isAllowedDocIpv6(candidate), true, `${rel} contains non-documentary IPv6 ${candidate}`);
    }

    for (const match of text.matchAll(URL_REGEX)) {
      let parsed: URL;
      try {
        parsed = new URL(match[0]);
      } catch {
        continue;
      }
      const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
      if (!host || isIP(host) !== 0 || !host.includes('.')) {
        continue;
      }
      const isExample = /(?:^|\.)example(?:\.com)?$/.test(host);
      assert.ok(
        isExample || ALLOWED_HOSTS.has(host),
        `${rel} links to unexpected external host ${host} (${match[0]})`,
      );
    }
  }
});

test('package.json has zero runtime dependencies and only typescript + @types/node in devDependencies', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };

  assert.deepEqual(Object.keys(pkg.dependencies ?? {}), []);
  assert.deepEqual(Object.keys(pkg.devDependencies ?? {}).sort(), ['@types/node', 'typescript']);
});

test('all GitHub Actions workflows pin every uses: reference to a 40-char commit SHA', () => {
  const workflowDir = path.join(REPO_ROOT, '.github', 'workflows');
  const workflowFiles = fs.readdirSync(workflowDir).filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'));
  assert.ok(workflowFiles.length > 0, 'expected at least one GitHub Actions workflow');

  const usesPattern = /^\s*-?\s*uses:\s*([^\s#]+)/gm;
  const pinnedShaPattern = /^[^@]+@[0-9a-f]{40}$/;

  for (const file of workflowFiles) {
    const content = fs.readFileSync(path.join(workflowDir, file), 'utf8');
    const matches = Array.from(content.matchAll(usesPattern));
    assert.ok(matches.length > 0, `${file} must reference actions`);
    for (const m of matches) {
      const ref = m[1]!;
      assert.match(ref, pinnedShaPattern, `${file} has unpinned action reference: ${ref}`);
    }
  }
});

test('SECURITY.md lists the current package.json major version as supported', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
    version: string;
  };
  const majorMatch = /^([0-9]+)\./.exec(pkg.version);
  assert.ok(majorMatch, `invalid semver in package.json: ${pkg.version}`);
  const major = majorMatch[1]!;

  const securityMd = fs.readFileSync(path.join(REPO_ROOT, 'SECURITY.md'), 'utf8');
  const supportedRowPattern = new RegExp(`^\\|\\s*${major}\\.x\\s*\\|\\s*yes\\s*\\|$`, 'im');
  assert.match(
    securityMd,
    supportedRowPattern,
    `SECURITY.md must list ${major}.x as supported ("| ${major}.x | yes |") for package.json version ${pkg.version}`,
  );
});
