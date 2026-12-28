#!/usr/bin/env node
import { createRedactor, sanitizeTerminalText } from '../redact.js';
import { runDoctorCli } from './doctor.js';

runDoctorCli(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err: unknown) => {
    const raw = err instanceof Error ? err.message : String(err);
    const safe = sanitizeTerminalText(createRedactor()(raw), 256);
    process.stderr.write(`argus-doctor: fatal error: ${safe}\n`);
    process.exitCode = 1;
  });
