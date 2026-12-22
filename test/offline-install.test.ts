import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import manifest from '../package.json' with { type: 'json' };
import { offlineInstallArgs } from './offline-install.ts';

function command(bin: string, args: string[], cwd: string): string {
  const result = spawnSync(bin, args, { cwd, encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  return result.stdout.trim();
}

// pnpm picks another store when the temporary directory is on a different filesystem from the checkout.
test('offline package install uses the store of the checkout', t => {
  const temporary = realpathSync(mkdtempSync(join(tmpdir(), 'unifi-axi-store-')));
  t.after(() => rmSync(temporary, { recursive: true, force: true }));
  const checkout = join(temporary, 'checkout');
  const prefix = join(temporary, 'install');
  const store = join(temporary, 'store');
  mkdirSync(checkout);
  mkdirSync(prefix);
  writeFileSync(join(checkout, 'package.json'), JSON.stringify({
    name: 'store-probe', version: '1.0.0', packageManager: manifest.packageManager,
    scripts: { locate: 'node -p process.env.npm_execpath' },
  }));
  writeFileSync(join(checkout, '.npmrc'), `store-dir=${store}\n`);
  const pnpm = command('pnpm', ['--silent', 'run', 'locate'], checkout);
  command(process.execPath, [pnpm, 'pack'], checkout);
  command(process.execPath, offlineInstallArgs(pnpm, checkout, prefix, join(checkout, 'store-probe-1.0.0.tgz')), checkout);
  const { storeDir } = JSON.parse(readFileSync(join(prefix, 'node_modules/.modules.yaml'), 'utf8')) as { storeDir: string };
  assert.equal(dirname(storeDir), store);
});
