import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

const { scripts } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

test('pnpm check:prepare installs locked dependencies before warming metadata', () => {
  assert.equal(scripts['check:prepare'], 'pnpm install --frozen-lockfile && node test/package-contract.ts --prepare');
});

test('pnpm check installs offline and builds before typechecking', () => {
  assert.ok(scripts.check.startsWith('pnpm install --offline --frozen-lockfile && pnpm build && pnpm typecheck && '), scripts.check);
});

test('package contract reports missing offline metadata before packing', t => {
  const cache = mkdtempSync(join(tmpdir(), 'unifi-axi-empty-cache-'));
  t.after(() => rmSync(cache, { recursive: true, force: true }));
  const result = spawnSync('pnpm', ['verify:package-contract'], {
    encoding: 'utf8',
    env: { ...process.env, npm_config_cache_dir: cache },
  });
  assert.ifError(result.error);
  const output = result.stdout + result.stderr;
  assert.equal(result.status, 1, output);
  assert.match(output, /ERR_PNPM_NO_OFFLINE_META/);
  assert.match(output, /unifi-axi-contract-.*metadata/);
  assert.ok(output.includes(cache), output);
  assert.match(output, /Restore the pnpm offline metadata cache before packing\. Run pnpm check:prepare/);
});
