import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

export function offlineInstallArgs(pnpm: string, checkout: string, prefix: string, archive: string): string[] {
  const store = spawnSync(process.execPath, [pnpm, 'store', 'path'], { cwd: checkout, encoding: 'utf8' });
  assert.ifError(store.error);
  assert.equal(store.status, 0, store.stdout + store.stderr);
  return [pnpm, '--dir', prefix, 'add', '--offline', '--store-dir', store.stdout.trim(), '--ignore-scripts', '--save-exact', archive];
}
