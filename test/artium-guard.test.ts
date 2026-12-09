import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { guardModuleSource } from '../scripts/artium-guard.mjs';

test('generated Artium guard loads from an output directory outside the repository', () => {
  const output = mkdtempSync(join(tmpdir(), 'unifi-artium-guard-'));
  try {
    const guard = join(output, 'scratch-guard.mjs');
    const egress = pathToFileURL(join(import.meta.dirname, 'fixtures/fake-egress.mjs')).href;
    writeFileSync(guard, guardModuleSource({ guardSource: egress, ports: [1], deniedLog: join(output, 'denied'), processLog: join(output, 'processes'), canary: 'synthetic' }));
    const result = spawnSync(process.execPath, ['--import', guard, '-e', ''], { encoding: 'utf8', timeout: 15_000 });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
  } finally {
    rmSync(output, { recursive: true, force: true });
  }
});
