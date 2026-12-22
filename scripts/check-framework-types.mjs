#!/usr/bin/env node
/**
 * Packs @panoptid/argus into an isolated temp directory, installs real
 * Express, Fastify, and NestJS packages there, extracts the verbatim README.md
 * adapter snippets (plus async-provider / helper checks), and typechecks them
 * under both --strict and --strict --exactOptionalPropertyTypes across
 * CommonJS (node10) and NodeNext module resolutions.
 *
 * Keeps package.json strictly zero-runtime-dep and devDependencies clean.
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const README_PATH = path.join(REPO_ROOT, 'README.md');
const TSC_BIN = path.join(
  REPO_ROOT,
  'node_modules',
  '.bin',
  process.platform === 'win32' ? 'tsc.cmd' : 'tsc',
);

if (!fs.existsSync(TSC_BIN)) {
  console.error(`tsc not found at ${TSC_BIN}; run pnpm install first.`);
  process.exit(1);
}

/**
 * Extracts the first ```ts code fence strictly within the markdown section
 * headed by headingPrefix (bounded by the next ## or ### heading).
 */
function extractReadmeSnippet(markdown, headingPrefix) {
  const headingIdx = markdown.indexOf(headingPrefix);
  if (headingIdx === -1) {
    throw new Error(`Could not find heading ${JSON.stringify(headingPrefix)} in README.md`);
  }
  const afterHeading = markdown.slice(headingIdx + headingPrefix.length);
  const nextHeading = /\r?\n#{1,3}\s+/.exec(afterHeading);
  const section = nextHeading ? afterHeading.slice(0, nextHeading.index) : afterHeading;
  const fenceMatch = /```ts\r?\n([\s\S]*?)```/.exec(section);
  if (!fenceMatch) {
    throw new Error(`Could not find \`\`\`ts code block inside section ${JSON.stringify(headingPrefix)}`);
  }
  return fenceMatch[1];
}

function run(cmd, args, cwd) {
  execFileSync(cmd, args, {
    cwd,
    stdio: 'inherit',
  });
}

const readme = fs.readFileSync(README_PATH, 'utf8');
const expressSnippet = extractReadmeSnippet(readme, '### Express (`@panoptid/argus/adapters/express`)');
const fastifySnippet = extractReadmeSnippet(readme, '### Fastify (`@panoptid/argus/adapters/fastify`)');
const nestjsSnippet = extractReadmeSnippet(readme, '### NestJS (`@panoptid/argus/adapters/nestjs`)');

const nestjsExtra = `
import { Module } from '@nestjs/common';
import {
  ARGUS_CLIENT_TOKEN,
  ArgusService,
  createArgusAsyncProvider,
  createArgusProvider,
} from '@panoptid/argus/adapters/nestjs';

const READONLY_INJECT = ['CONFIG_TOKEN'] as const;

@Module({
  providers: [
    createArgusProvider({ disabled: true }, undefined, ARGUS_CLIENT_TOKEN),
    createArgusAsyncProvider(
      (cfg: { disabled: boolean }) => ({ config: cfg }),
      READONLY_INJECT,
    ),
  ],
  exports: [ArgusService, ARGUS_CLIENT_TOKEN],
})
export class ArgusAsyncModule {}
`;

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'argus-ts-frameworks-'));
try {
  // Pack current built package into tmpDir and unpack it as node_modules/@panoptid/argus.
  const packOut = execFileSync('npm', ['pack', '--pack-destination', tmpDir], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const tarball = packOut.trim().split(/\r?\n/).pop();
  if (!tarball) {
    throw new Error('npm pack did not output a tarball filename');
  }

  fs.writeFileSync(
    path.join(tmpDir, 'package.json'),
    JSON.stringify({ name: 'argus-framework-typecheck', private: true }, null, 2) + '\n',
  );

  // Install real framework packages in isolation with scripts disabled.
  run(
    'npm',
    [
      'install',
      '--no-audit',
      '--no-fund',
      '--ignore-scripts',
      '--no-save',
      'express@5',
      '@types/express@5',
      'fastify@5',
      '@nestjs/common@11',
      'reflect-metadata@0.2',
      'rxjs@7',
    ],
    tmpDir,
  );

  const pkgDir = path.join(tmpDir, 'node_modules', '@panoptid', 'argus');
  fs.mkdirSync(pkgDir, { recursive: true });
  run('tar', ['-xzf', path.join(tmpDir, tarball), '-C', pkgDir, '--strip-components=1'], tmpDir);

  const snippets = [
    { name: 'express-readme', code: expressSnippet },
    { name: 'fastify-readme', code: fastifySnippet },
    { name: 'nestjs-readme', code: nestjsSnippet },
    { name: 'nestjs-async', code: nestjsExtra },
  ];

  for (const s of snippets) {
    fs.writeFileSync(path.join(tmpDir, `${s.name}.ts`), s.code, 'utf8');
    fs.writeFileSync(path.join(tmpDir, `${s.name}.mts`), s.code, 'utf8');
  }

  const modes = [
    {
      label: 'commonjs/node10',
      ext: '.ts',
      flags: ['--module', 'commonjs', '--moduleResolution', 'node10'],
    },
    {
      label: 'nodenext',
      ext: '.mts',
      flags: ['--module', 'nodenext', '--moduleResolution', 'nodenext'],
    },
  ];

  const strictSets = [
    { label: 'strict', flags: ['--strict'] },
    {
      label: 'strict+exactOptionalPropertyTypes',
      flags: ['--strict', '--exactOptionalPropertyTypes'],
    },
  ];

  for (const mode of modes) {
    for (const strictSet of strictSets) {
      for (const s of snippets) {
        const file = `${s.name}${mode.ext}`;
        console.log(`Typechecking ${file} (${mode.label}, ${strictSet.label})...`);
        run(
          TSC_BIN,
          [
            '--noEmit',
            '--skipLibCheck',
            '--target',
            'ES2022',
            '--esModuleInterop',
            '--experimentalDecorators',
            ...mode.flags,
            ...strictSet.flags,
            file,
          ],
          tmpDir,
        );
      }
    }
  }

  console.log('All Express, Fastify, and NestJS README snippets typechecked cleanly.');
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
