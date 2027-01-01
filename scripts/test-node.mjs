import { readdirSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { run } from 'node:test';
import { spec } from 'node:test/reporters';

// Fixtures, helpers and verification entry points run outside node:test.
const supportFiles = new Set([
  'application.mjs',
  'b4.ts',
  'bodyless.ts',
  'credentials.mjs',
  'dns-traffic-fixtures.ts',
  'fixtures/artium-proof.ts',
  'fixtures/catalogue.json',
  'fixtures/contracts.json',
  'fixtures/fake-egress.mjs',
  'fixtures/internal-settings.json',
  'fixtures/internal-system.json',
  'internal-harness.ts',
  'fixtures/no-network.mjs',
  'fixtures/variant-obligations.json',
  'fixtures/vendor-errors.json',
  'fixtures/write-guard.ts',
  'guest-devices.ts',
  'hotspot-guests.ts',
  'integrations.ts',
  'inventory.mjs',
  'offline-install.ts',
  'package-contract.ts',
  'policies.mjs',
  'policy-fixtures.ts',
  'policy-writes.ts',
  'protocol-variants.ts',
  'reads.mjs',
  'retired-gate-scan.ts',
  'tsconfig.json',
  'variant-coverage.ts',
  'wifi-vouchers.ts',
  'writes.ts',
]);
const files = readdirSync('test', { recursive: true, withFileTypes: true })
  .filter(entry => !entry.isDirectory())
  .map(entry => join(entry.parentPath, entry.name))
  .filter(file => !supportFiles.has(relative('test', file).split(sep).join('/')))
  .sort();

const tests = run({ files });
tests.on('test:summary', ({ file, success, counts }) => {
  if (file) return;
  if (!success) process.exitCode = 1;
  if (counts.todo || counts.skipped) {
    console.error('Remove skipped and TODO tests before running validation.');
    process.exitCode = 1;
  }
});
tests.on('test:diagnostic', ({ message }) => {
  if (message.includes('--test-only')) {
    console.error('Remove exclusive tests before running validation.');
    process.exitCode = 1;
  }
});
tests.pipe(spec()).pipe(process.stdout);
