import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

function runFixture(t, filename, source, platform = process.platform) {
  const cwd = mkdtempSync(join(tmpdir(), 'unifi-node-runner-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  mkdirSync(join(cwd, 'test'));
  for (const name of ['private-file.mjs', 'paging.mjs', 'transport.mjs']) {
    writeFileSync(join(cwd, 'test', name), '');
  }
  writeFileSync(join(cwd, 'test', filename), source);
  const runner = new URL('../scripts/test-node.mjs', import.meta.url);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  writeFileSync(join(cwd, 'run.mjs'), `
    Object.defineProperty(process, 'platform', { value: ${JSON.stringify(platform)} });
    await import(${JSON.stringify(runner)});
  `);
  const result = spawnSync(process.execPath, ['run.mjs'], { cwd, env, encoding: 'utf8' });
  assert.ifError(result.error);
  const output = result.stdout + result.stderr;
  assert.equal(result.status, 1, output);
  return output;
}

test('Node validation executes unlisted plain mjs tests', t => {
  const output = runFixture(t, 'review-unlisted.mjs', `
    import { test } from 'node:test';
    test('plain module sentinel', () => { throw new Error('unlisted failure'); });
  `);
  assert.match(output, /unlisted failure/);
});

test('Node validation rejects unrelated skips on Windows', t => {
  const output = runFixture(t, 'review.test.mjs', `
    import { test } from 'node:test';
    test.skip('skipped sentinel', () => {});
  `, 'win32');
  assert.match(output, /Remove skipped and TODO tests/);
});
