import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { scanRetiredGate } from './retired-gate-scan.ts';

const root = fileURLToPath(new URL('../', import.meta.url));

function withTree(files: Record<string, string>, run: (directory: string) => void): void {
  const directory = mkdtempSync(join(tmpdir(), 'retired-gate-'));
  try {
    for (const [name, content] of Object.entries(files)) {
      mkdirSync(join(directory, name, '..'), { recursive: true });
      writeFileSync(join(directory, name), content);
    }
    run(directory);
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}

test('repo does not describe a retired gate', () => {
  const offenders = scanRetiredGate(root);
  assert.deepEqual(offenders, [], `Retired gate still referenced at: ${offenders.join(', ')}. Describe pnpm check and independent review instead.`);
});

test('guard scans Markdown files with any extension case', () => {
  withTree({ 'docs/Notes.MD': 'the no-mistakes gate\n', 'docs/guide.markdown': 'ok\nno-mistakes here\n' }, directory => {
    assert.deepEqual(scanRetiredGate(directory).sort(), ['docs/Notes.MD:1', 'docs/guide.markdown:2']);
  });
});

test('guard skips only changelog files by exact name', () => {
  withTree({
    'docs/CHANGELOG.md': 'no-mistakes\n',
    'docs/changelog-policy.md': 'no-mistakes\n',
    'docs/design/history.md': 'no-mistakes\n',
  }, directory => {
    assert.deepEqual(scanRetiredGate(directory), ['docs/changelog-policy.md:1']);
  });
});

test('guard flags the gate name after a dot', () => {
  withTree({ 'README.md': 'see .no-mistakes.yaml for settings\n' }, directory => {
    assert.deepEqual(scanRetiredGate(directory), ['README.md:1']);
  });
});

test('guard skips changelog files with any single extension', () => {
  withTree({ 'docs/CHANGELOG.markdown': 'no-mistakes\n', 'docs/changelog.txt.md': 'no-mistakes\n' }, directory => {
    assert.deepEqual(scanRetiredGate(directory), ['docs/changelog.txt.md:1']);
  });
});
