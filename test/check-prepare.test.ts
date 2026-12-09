import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const { scripts } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

test('pnpm check installs dependencies offline before anything else', () => {
  assert.ok(scripts.check.startsWith('pnpm install --offline --frozen-lockfile && '), scripts.check);
});
