import assert from 'node:assert/strict';
import { mkdirSync, readFileSync, writeFileSync, existsSync, statSync, symlinkSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { decode } from '@toon-format/toon';

interface SetupResult { setup: { status: string; digest: string; changed: boolean; targets: string[] } }
interface ErrorResult { error: { code: string } }
interface Context {
  cli: (args: string[], status?: number, env?: Record<string, string>) => string;
  temporary: string;
  user: string;
  guard: string;
  executable: string;
}

export function verifyIntegrations({ cli: installedCli, temporary, user, guard, executable }: Context): void {
  let integrationPath = process.env.PATH ?? '';
  if (process.platform !== 'win32') {
    const competing = join(temporary, 'competing-bin');
    const current = join(temporary, 'current-bin');
    mkdirSync(competing); mkdirSync(current);
    writeFileSync(join(competing, 'unifi-axi'), "#!/usr/bin/env node\nprocess.stdout.write('error:\\n  code: WRONG_INSTALLATION\\n');\n", { mode: 0o700 });
    symlinkSync(executable, join(current, 'unifi-axi'));
    integrationPath = [competing, current, integrationPath].join(delimiter);
  }
  const cli: Context['cli'] = (args, status, env) => installedCli(args, status, { PATH: integrationPath, ...env });
  const hookEnvironment = { PATH: integrationPath, NODE_OPTIONS: `--import=${guard}`, SYNTHETIC_KEY: '' };
  const config = join(temporary, 'integration-profiles.json');
  writeFileSync(config, JSON.stringify({ version: 1, profiles: {
    lab: { origin: 'https://synthetic.invalid', apiKey: { env: 'SYNTHETIC_KEY' } },
  } }), { mode: 0o600 });
  for (const app of ['claude', 'codex', 'opencode']) {
    const directory = join(temporary, `scope ${app}`);
    mkdirSync(directory);
    const args = ['setup', '--app', app, '--directory', directory, '--profile', 'lab', '--config', config];
    const preview = decode(cli(args)) as unknown as SetupResult;
    for (const path of preview.setup.targets) assert.equal(existsSync(path), false, 'Preview creates nothing');
    assert.equal((decode(cli([...args, '--execute', '--confirm', 'wrong'], 1)) as unknown as ErrorResult).error.code, 'CONFIRMATION_REQUIRED');
    const installed = decode(cli([...args, '--execute', '--confirm', preview.setup.digest])) as unknown as SetupResult;
    assert.equal(installed.setup.status, 'installed');
    const times = installed.setup.targets.map(path => statSync(path).mtimeMs);
    const again = decode(cli([...args, '--execute', '--confirm', preview.setup.digest])) as unknown as SetupResult;
    assert.equal(again.setup.status, 'no-op');
    assert.deepEqual(again.setup.targets.map(path => statSync(path).mtimeMs), times);
    if (app !== 'opencode') {
      const target = installed.setup.targets[0]!;
      const document = JSON.parse(readFileSync(target, 'utf8'));
      const command = document.hooks.SessionStart[0].hooks[0].command as string;
      const outside = spawnSync(command, { shell: true, cwd: user, encoding: 'utf8', env: hookEnvironment });
      assert.equal(outside.status, 0, outside.stderr);
      assert.equal(outside.stdout, '', 'Hooks emit no context outside the selected directory');
      const inside = spawnSync(command, { shell: true, cwd: directory, encoding: 'utf8',
        env: hookEnvironment });
      assert.equal(inside.status, 1, inside.stdout + inside.stderr);
      assert.equal((decode(inside.stdout) as unknown as ErrorResult).error.code, 'AUTH_REQUIRED', 'The installed hook resolves its bound profile');
      document.unrelated = { keep: true };
      writeFileSync(target, JSON.stringify(document));
      const repair = decode(cli(args)) as unknown as SetupResult;
      writeFileSync(target, JSON.stringify({ ...document, changedAfterPreview: true }));
      assert.equal((decode(cli([...args, '--execute', '--confirm', repair.setup.digest], 1)) as unknown as ErrorResult).error.code, 'CONFIRMATION_REQUIRED');
      const next = decode(cli(args)) as unknown as SetupResult;
      cli([...args, '--execute', '--confirm', next.setup.digest]);
      assert.deepEqual(JSON.parse(readFileSync(target, 'utf8')).unrelated, { keep: true });
      if (app === 'codex') assert.deepEqual(installed.setup.targets, [target], 'Codex setup targets only hooks.json');
    } else {
      const plugin = pathToFileURL(installed.setup.targets[0]!).href;
      const script = `const { UnifiContext } = await import(${JSON.stringify(plugin)});
const hooks = await UnifiContext();
const output = { system: [] };
await hooks['experimental.chat.system.transform']({}, output);
console.log(JSON.stringify(output.system));`;
      const outside = spawnSync(process.execPath, ['--input-type=module', '-e', script],
        { cwd: user, encoding: 'utf8', env: hookEnvironment });
      assert.equal(outside.status, 0, outside.stderr);
      assert.deepEqual(JSON.parse(outside.stdout), [], 'The plugin emits no context outside the selected directory');
      const inside = spawnSync(process.execPath, ['--input-type=module', '-e', script],
        { cwd: directory, encoding: 'utf8', env: hookEnvironment });
      assert.equal(inside.status, 0, inside.stderr);
      const context = JSON.parse(inside.stdout) as string[];
      assert.equal(context.length, 1);
      assert.equal((decode(context[0]!) as unknown as ErrorResult).error.code, 'AUTH_REQUIRED', 'The generated plugin executes the bound installation and profile');
    }
    assert.equal((decode(cli(args, 1, { UNIFI_AXI_HOSTED: '1' })) as unknown as ErrorResult).error.code, 'HOSTED_DENIED');
  }
  const codexConfigs: Record<string, string | undefined> = { missing: undefined, existing: 'model = "example"\n[features]\nhooks = false\n', invalid: '[features\n' };
  for (const [name, before] of Object.entries(codexConfigs)) {
    const directory = join(temporary, `codex-config-${name}`);
    mkdirSync(join(directory, '.codex'), { recursive: true });
    const target = join(directory, '.codex/config.toml');
    if (before !== undefined) writeFileSync(target, before);
    const args = ['setup', '--app', 'codex', '--directory', directory, '--profile', 'lab', '--config', config];
    const preview = decode(cli(args)) as unknown as SetupResult;
    const installed = decode(cli([...args, '--execute', '--confirm', preview.setup.digest])) as unknown as SetupResult;
    assert.equal(installed.setup.status, 'installed', name);
    if (before === undefined) assert.equal(existsSync(target), false, `${name}: setup creates no Codex config.toml`);
    else assert.deepEqual(readFileSync(target), Buffer.from(before), `${name}: setup leaves Codex config.toml byte for byte unchanged`);
  }
  for (const folder of ['.claude', '.codex', '.opencode']) assert.equal(existsSync(join(user, folder)), false, 'Normal commands install no integrations');
}
