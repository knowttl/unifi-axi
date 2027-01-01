import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, mkdirSync, existsSync, rmSync, readdirSync } from 'node:fs';
import { availableParallelism, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decode } from '@toon-format/toon';
import { verifyCredentials } from '../test/credentials.mjs';
import { verifyIntegrations } from '../test/integrations.ts';
import { offlineInstallArgs } from '../test/offline-install.ts';
import contractVersions from '../src/contract-versions.json' with { type: 'json' };

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2).filter(arg => arg !== '--');
assert.ok(args.length === 0 || (args.length === 2 && args[0] === '--task' && ['B1.1', 'B1.2', 'B1.2a', 'B2.0', 'B2.2', 'B2.3', 'B2.4', 'B2.5', 'B2.6', 'B2.7', 'B2.8', 'B2.9', 'B2.10', 'B3.1', 'B3.2', 'B3.3', 'B4.0', 'B4.1', 'B4.2', 'B4.3', 'B4.4', 'B4.5', 'B4.6', 'B4.7', 'B4.8', 'B4.9', 'B4.10', 'B4.11'].includes(args[1])),
  'Select an implemented task. Unknown, future, duplicate or incomplete selectors fail.');
const temporary = mkdtempSync(join(tmpdir(), 'unifi-axi-packaged-'));
const prefix = join(temporary, 'install');
const user = join(temporary, 'user');
mkdirSync(prefix);
mkdirSync(user);
const networkLog = join(temporary, 'network-attempts');
const guard = fileURLToPath(new URL('../test/fixtures/no-network.mjs', import.meta.url));
const sourcePackage = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const expected = JSON.parse(readFileSync(join(root, 'test/fixtures/catalogue.json'), 'utf8'));
const implemented = ['info', 'site list', 'country list', 'dpi application list', 'dpi category list', 'device pending list',
  'client action', 'device adopt', 'device remove', 'device action', 'device interfaces ports action',
  'device-tag list', 'radius profile list', 'vpn server list', 'vpn site-to-site-tunnel list', 'wan list',
  'device list', 'device show', 'device statistics latest', 'client list', 'client show', 'network list', 'network show', 'network references',
  'acl-rule list', 'acl-rule order show', 'acl-rule show', 'dns policy list', 'dns policy show',
  'firewall policy list', 'firewall policy order show', 'firewall policy show', 'firewall zone list', 'firewall zone show',
  'hotspot voucher list', 'hotspot voucher show', 'switching lag list', 'switching lag show',
  'switching mc-lag-domain list', 'switching mc-lag-domain show', 'switching switch-stack list', 'switching switch-stack show',
  'traffic-list list', 'traffic-list show', 'wifi broadcast list', 'wifi broadcast show', 'network create', 'network delete', 'network update',
  'firewall policy create', 'firewall policy order set', 'firewall policy delete', 'firewall policy patch', 'firewall policy update',
  'firewall zone create', 'firewall zone delete', 'firewall zone update', 'acl-rule create', 'acl-rule order set', 'acl-rule delete', 'acl-rule update',
  'wifi broadcast create', 'wifi broadcast update', 'wifi broadcast delete', 'hotspot voucher create', 'hotspot voucher delete', 'hotspot voucher delete-many',
  'hotspot guest list', 'hotspot guest show', 'hotspot guest unauthorize-many', 'hotspot guest unauthorize', 'hotspot guest password issue', 'hotspot guest password revoke',
  'dns policy create', 'dns policy update', 'dns policy delete', 'traffic-list create', 'traffic-list update', 'traffic-list delete'];
const expectedStatus = command => implemented.includes(command) ? 'implemented' : 'not-implemented';
const detail = ['network update', 'firewall policy order set', 'firewall policy delete', 'firewall policy patch', 'firewall policy update',
  'client action', 'device remove', 'device action', 'device interfaces ports action',
  'dns policy update', 'dns policy delete', 'traffic-list update', 'traffic-list delete',
  'firewall zone delete', 'firewall zone update', 'acl-rule delete', 'acl-rule update',
  'network delete', 'device show', 'device statistics latest', 'client show', 'network show', 'network references',
  'acl-rule show', 'dns policy show', 'firewall policy order show', 'firewall policy show', 'firewall zone show',
  'hotspot voucher show', 'hotspot guest show', 'hotspot guest unauthorize-many', 'hotspot guest unauthorize',
  'hotspot guest password issue', 'hotspot guest password revoke', 'switching lag show', 'switching mc-lag-domain show', 'switching switch-stack show',
  'traffic-list show', 'wifi broadcast show', 'wifi broadcast update', 'wifi broadcast delete', 'hotspot voucher delete', 'hotspot voucher delete-many'];
const pnpmScript = process.env.npm_execpath;
assert.ok(pnpmScript, 'Run this entry through pnpm verify:packaged');

function command(bin, args, options = {}) {
  const result = spawnSync(bin, args, { cwd: root, encoding: 'utf8', timeout: 120_000, ...options });
  assert.ifError(result.error);
  assert.equal(result.signal, null, `Command terminated: ${result.stderr}`);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  return result;
}

async function pool(items, run, width = availableParallelism()) {
  const results = new Array(items.length);
  let next = 0;
  let failure;
  const workers = Array.from({ length: Math.min(width, items.length) }, async () => {
    while (failure === undefined && next < items.length) {
      const index = next++;
      try {
        results[index] = await run(items[index]);
      } catch (error) {
        failure ??= { error };
      }
    }
  });
  await Promise.all(workers);
  if (failure) throw failure.error;
  return results;
}

function sha(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

try {
  const sourceHashes = {};
  const evidence = readFileSync(join(root, 'evidence/README.md'), 'utf8');
  for (const line of evidence.split('\n').filter(line => /^\| (sources|fixtures)\//.test(line))) {
    const [, file, packPath, hash] = line.split('|').map(cell => cell.trim());
    assert.equal(file, packPath, 'Retain relative pack paths');
    assert.equal(sha(readFileSync(join(root, 'evidence', file))), hash, `Retained hash: ${file}`);
    sourceHashes[file] = hash;
  }
  assert.equal(Object.keys(sourceHashes).length, 6, 'All six retained files must be checked');
  command(process.execPath, [pnpmScript, 'pack', '--pack-destination', temporary]);
  const archives = readdirSync(temporary).filter(file => file.endsWith('.tgz'));
  assert.equal(archives.length, 1);
  const archive = join(temporary, archives[0]);
  const integrity = sha(readFileSync(archive));
  command(process.execPath, offlineInstallArgs(pnpmScript, root, prefix, archive));
  const installed = join(prefix, 'node_modules/@knowttl/unifi-axi');
  const installedPackage = JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8'));
  assert.equal(installedPackage.name, '@knowttl/unifi-axi');
  assert.equal(installedPackage.version, sourcePackage.version, 'Reject stale artifact identity');
  const executable = join(installed, installedPackage.bin['unifi-axi']);
  const env = {
    PATH: process.env.PATH, SystemRoot: process.env.SystemRoot,
    HOME: user, USERPROFILE: user, APPDATA: user, LOCALAPPDATA: user,
    XDG_CONFIG_HOME: user, XDG_STATE_HOME: user, TMPDIR: temporary, TEMP: temporary, TMP: temporary,
    UNIFI_AXI_TEST_NETWORK_LOG: networkLog,
  };
  assert.equal(command(process.execPath, [pnpmScript, '--dir', prefix, 'exec', 'unifi-axi', '--version'],
    { cwd: user, env }).stdout, `${sourcePackage.version}\n`, 'The installed package-manager launcher must work');

  // Prove the guard detects a swallowed external-boundary failure before trusting zero attempts.
  command(process.execPath, ['--import', guard, '-e', "import('node:net').then(({connect}) => {try {connect(9, '127.0.0.1')} catch {}})"], { env });
  assert.equal(readFileSync(networkLog, 'utf8'), 'network-attempt\n');
  rmSync(networkLog);

  const compileCache = join(temporary, 'compile-cache');
  const spawnOptions = (args, extraEnv, guarded) => [process.execPath, [...(guarded ? ['--import', guard] : []), executable, ...args], {
    cwd: user, env: { ...env, NODE_COMPILE_CACHE: compileCache, ...extraEnv }, encoding: 'utf8', timeout: 10_000,
  }];

  function accept(args, status, result) {
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    assert.equal(result.status, status, `${args.join(' ')}\n${result.stdout}\n${result.stderr}`);
    assert.equal(result.stderr, '', 'Structured output must stay on stdout');
    assert.equal(existsSync(networkLog), false, 'No network attempt, even if the command catches the error');
    return result.stdout;
  }

  function cli(args, status = 0, extraEnv = {}, guarded = true) {
    return accept(args, status, spawnSync(...spawnOptions(args, extraEnv, guarded)));
  }

  async function cliAsync(args, status = 0, extraEnv = {}) {
    const [file, argv, options] = spawnOptions(args, extraEnv, true);
    const child = spawn(file, argv, { cwd: options.cwd, env: options.env, timeout: options.timeout, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '', stderr = '';
    child.stdout.setEncoding('utf8').on('data', value => { stdout += value; });
    child.stderr.setEncoding('utf8').on('data', value => { stderr += value; });
    const [error, [code, signal]] = await new Promise(resolve => {
      child.once('error', failure => resolve([failure, [null, null]]));
      child.once('close', (...closed) => resolve([undefined, closed]));
    });
    return accept(args, status, { error, status: code, signal, stdout, stderr });
  }

  const discovery = decode(cli(['commands']));
  const official = discovery.commands.filter(entry => entry.apiSurface === 'official');
  assert.equal(official.length, expected.length);
  assert.deepEqual(official, expected.map(({ id, command, effect, versions }) => ({ id, command, effect, status: expectedStatus(command), versions, apiSurface: 'official' })));
  const records = group => ['list', 'show', 'create', 'update', 'delete']
    .map((action, index) => [`${group} ${action}`, index < 2 ? 'read' : 'write', 'internal']);
  assert.deepEqual(discovery.commands.filter(entry => entry.apiSurface !== 'official').map(({ command, effect, apiSurface }) => [command, effect, apiSurface]), [
    ['client reservation list', 'read', 'internal'], ['client reservation show', 'read', 'internal'],
    ['client reservation set', 'write', 'internal'], ['client reservation clear', 'write', 'internal'],
    ['client block', 'write', 'internal'], ['client unblock', 'write', 'internal'], ['client reconnect', 'write', 'internal'],
    ['client metadata list', 'read', 'internal'], ['client metadata show', 'read', 'internal'], ['client metadata set', 'write', 'internal'],
    ['switch port list', 'read', 'internal'], ['switch port set', 'write', 'internal'], ['switch port reset', 'write', 'internal'],
    ...['switch port-profile', 'route static', 'route traffic', 'port-forward', 'nat'].flatMap(records),
    ...['ap-group', 'dhcp-option'].flatMap(records),
    ['network dhcp-option list', 'read', 'internal'], ['network dhcp-option set', 'write', 'internal'], ['network dhcp-option clear', 'write', 'internal'],
    ['device radio list', 'read', 'internal'], ['device radio set', 'write', 'internal'],
    ['device config show', 'read', 'internal'], ['device config set', 'write', 'internal'],
    ['device firmware list', 'read', 'internal'], ['device firmware upgrade', 'write', 'internal'],
    ...records('wan config').filter(([command]) => /(list|show|update)$/.test(command)),
    ...['vpn config', 'radius config', 'radius user'].flatMap(records),
    ['threat show', 'read', 'internal'], ['threat set', 'write', 'internal'],
    ['country-block show', 'read', 'internal'], ['country-block set', 'write', 'internal'],
    ['backup list', 'read', 'internal'], ['backup create', 'write', 'internal'], ['backup delete', 'write', 'internal'],
    ['backup restore', 'write', 'internal'], ['backup schedule show', 'read', 'internal'], ['backup schedule set', 'write', 'internal'],
    ['admin role list', 'read', 'internal'], ['admin role set', 'write', 'internal'], ['admin role revoke', 'write', 'internal'],
    ['alerts show', 'read', 'internal'], ['alerts set', 'write', 'internal'],
    ['syslog show', 'read', 'internal'], ['syslog set', 'write', 'internal'],
  ]);
  assert.equal(discovery.count, discovery.commands.length);
  const top = decode(cli(['--help']));
  assert.deepEqual(top.examples, ['unifi-axi commands', 'unifi-axi info --help', 'unifi-axi auth status']);
  assert.deepEqual(top.commands.filter(entry => entry.command === 'info'), [{ command: 'info', status: 'implemented' }]);
  const rows = await pool(expected, async operation => {
    const words = operation.command.split(' ');
    const help = decode(await cliAsync([...words, '--help']));
    assert.equal(help.command, operation.command);
    assert.equal(help.effect, operation.effect);
    assert.equal(help.method, operation.method);
    assert.equal(help.path, operation.path);
    assert.deepEqual(help.versions, operation.versions);
    assert.equal(help.status, expectedStatus(operation.command));
    assert.deepEqual(help.examples[0], `unifi-axi ${operation.command} --help`);
    const unfinished = decode(await cliAsync(words, detail.includes(operation.command) ? 2 : 1, { UNIFI_AXI_ORIGIN: 'https://127.0.0.1:9' }));
    assert.equal(unfinished.error.code, detail.includes(operation.command) ? 'INVALID_ARGUMENT' : expectedStatus(operation.command) === 'implemented' ? 'CONFIG_INVALID' : 'NOT_IMPLEMENTED');
    const unknown = decode(await cliAsync([...words, '--misspelled'], 2, { UNIFI_AXI_ORIGIN: 'https://127.0.0.1:9' }));
    assert.equal(unknown.error.code, 'UNKNOWN_FLAG');
    assert.equal(unknown.help[0].includes('--help'), true);
    return { task: 'B1.1', acceptance: 'STEP-B1.1', operation: operation.id,
      version: operation.versions, variant: null, direction: 'static-discovery', status: 'passed' };
  });
  for (const entry of top.commands.filter(entry => !expected.some(operation => operation.command === entry.command))) {
    const words = entry.command.split(' ');
    const help = decode(cli([...words, '--help']));
    assert.equal(help.command, entry.command);
    if (['write show', 'write reconcile'].includes(entry.command)) {
      assert.equal(decode(cli(words, 2)).error.code, 'INVALID_ARGUMENT');
    }
  }
  for (const [args, code] of [
    [['site', 'list', '--limit', '201'], 'INVALID_ARGUMENT'],
    [['site', 'list', '--offset', '-1'], 'INVALID_ARGUMENT'],
    [['site', 'list', '--limit', '1.5'], 'INVALID_ARGUMENT'],
    [['site', 'list', '--limit', 'no'], 'INVALID_ARGUMENT'],
    [['site', 'list', '--limit'], 'INVALID_ARGUMENT'],
    [['site', 'list', '--limit', '1', '--limit', '2'], 'DUPLICATE_FLAG'],
    [['info', '--profile', 'one', '--profile', 'two'], 'DUPLICATE_FLAG'],
    [['info', '--help', '--misspelled'], 'UNKNOWN_FLAG'],
    [['info', '--help=true'], 'INVALID_ARGUMENT'],
    [['info', 'unexpected'], 'UNKNOWN_COMMAND'],
    [['OP-999'], 'UNKNOWN_COMMAND'],
    [['--misspelled'], 'UNKNOWN_FLAG'],
  ]) assert.equal(decode(cli(args, 2)).error.code, code);
  for (const suffix of [[], ['--profile', 'example']]) {
    assert.equal(decode(cli(['frobnicate', ...suffix], 2)).error.code, 'UNKNOWN_COMMAND');
  }
  const clientHelp = decode(cli(['client', 'list', '--help']));
  assert.equal(clientHelp.flags.find(flag => flag.name === '--site').required, false);
  const wifiHelp = decode(cli(['wifi', 'broadcast', 'create', '--help']));
  assert.match(wifiHelp.bodyFile, /owner-only/);
  assert.match(wifiHelp.requestBody[0].schema, /Wifi broadcast create or update/);
  assert.match(wifiHelp.requestBody[0].contract, /network-/);
  assert.equal(wifiHelp.requestBody[0].shape.find(shape => shape.variant === 'STANDARD').fields
    .find(field => field.name === 'securityConfiguration').required, true);
  assert.equal(decode(cli(['site', 'list', '--limit=0', '--offset', '0'], 1)).error.code, 'PROFILE_REQUIRED');
  assert.equal(decode(cli([], 1)).error.code, 'PROFILE_REQUIRED');
  assert.equal(decode(cli(['auth', 'status'], 1)).error.code, 'PROFILE_REQUIRED');
  assert.equal(decode(cli(['auth', 'status'], 1, { UNIFI_AXI_ORIGIN: 'https://127.0.0.1:9' })).error.code, 'CONFIG_INVALID');

  const metadata = JSON.parse(command(process.execPath, ['--input-type=module', '-e',
    "import {catalogue} from '@knowttl/unifi-axi/catalogue';import capabilities from '@knowttl/unifi-axi/capabilities' with {type:'json'};import {readFileSync} from 'node:fs';const skill=readFileSync(new URL(import.meta.resolve('@knowttl/unifi-axi/skill')),'utf8');console.log(JSON.stringify({catalogue,capabilities,skill}));"], { cwd: prefix, env }).stdout);
  verifyIntegrations({ cli, temporary, user, guard, executable });
  assert.equal(metadata.capabilities.stage, 'B4.11', 'Packaged capabilities identify the current implementation stage');
  assert.deepEqual(metadata.catalogue.map(({ id, command, vendorOperationId, method, path, effect, contracts }) =>
    ({ id, command, vendorOperationId, method, path, effect, versions: contracts.map(entry => entry.version) })), expected);
  assert.deepEqual(metadata.capabilities.operations, metadata.catalogue, 'Generated metadata must match the public catalogue');
  const skillRows = metadata.skill.split('\n').filter(line => line.startsWith('| ') && !line.startsWith('| Command'))
    .map(line => line.split('|').slice(1, -1).map(cell => cell.trim()));
  assert.deepEqual(skillRows, expected.map(({ command, effect }) => [command, effect, expectedStatus(command)]),
    'The generated public skill must describe the agreed command surface');
  assert.match(metadata.skill, /Hosted runs refuse setup and local secret export\. They also refuse official writes unless the profile sets writes\.allowWrites: true, and internal writes unless it sets internalApi\.allowWrites: true and an internalApi\.operations list\./,
    'The skill names every hosted refusal');
  assert.match(metadata.skill, /write reconcile also records what it observed in the local journal/, 'The skill says what the read label of write reconcile means');
  assert.deepEqual(metadata.capabilities.localCommands.find(entry => entry.command === 'write reconcile'), { command: 'write reconcile', effect: 'read', apiSurface: 'local' });
  for (const version of Object.keys(contractVersions)) {
    const contract = JSON.parse(readFileSync(join(installed, `evidence/sources/network-${version}-openapi.json`), 'utf8'));
    const pairs = Object.entries(contract.paths).flatMap(([path, methods]) => Object.entries(methods)
      .map(([method, value]) => ({ method: method.toUpperCase(), path, vendorOperationId: value.operationId })));
    const byOperation = (a, b) => a.vendorOperationId.localeCompare(b.vendorOperationId);
    const versionExpected = expected.filter(entry => entry.versions.includes(version));
    assert.equal(versionExpected.length, version === '11.1.61' ? 79 : 73, `Expected operation count for ${version}`);
    assert.deepEqual(pairs.toSorted(byOperation),
      versionExpected.map(({ method, path, vendorOperationId }) => ({ method, path, vendorOperationId })).toSorted(byOperation));
    for (const operation of metadata.catalogue) {
      const source = contract.paths[operation.path]?.[operation.method.toLowerCase()];
      const retained = operation.contracts.find(entry => entry.version === version);
      if (source) {
        assert.ok(retained, `Missing ${operation.id} contract for ${version}`);
        assert.deepEqual(retained.parameters, source.parameters ?? []);
        assert.deepEqual(retained.requestBody, source.requestBody);
        assert.deepEqual(retained.responses, source.responses);
      } else {
        assert.equal(retained, undefined, `Unexpected ${operation.id} contract for ${version}`);
      }
    }
  }

  const median = values => values.toSorted((a, b) => a - b)[Math.floor(values.length / 2)];
  const timings = {};
  for (const flag of ['-v', '-V', '--version']) {
    const floor = [], version = [];
    for (let sample = 0; sample < 11; sample++) {
      let start = performance.now();
      command(process.execPath, ['-e', 'console.log(1)'], { cwd: user, env });
      floor.push(performance.now() - start);
      start = performance.now();
      assert.equal(cli([flag], 0, { NODE_COMPILE_CACHE: undefined }, false), `${sourcePackage.version}\n`);
      version.push(performance.now() - start);
    }
    timings[flag] = { floorMedianMs: median(floor), versionMedianMs: median(version), ratio: median(version) / median(floor) };
    assert.ok(timings[flag].ratio <= 2, `${flag} must remain within twice this host's bare Node median: ${JSON.stringify(timings[flag])}`);
  }
  assert.equal(new Set(rows.map(row => row.operation)).size, expected.length, 'No duplicate or missing results');
  if (args[1] !== 'B1.1') rows.push(...await verifyCredentials({ executable, installed, temporary, guard,
    env: { ...env, NODE_COMPILE_CACHE: join(temporary, 'compile-cache') },
    journey: args[1] !== 'B1.2', writeTask: args[1] === undefined || args[1] === 'B4.11' ? 'all' : /B[34]\./.test(args[1]) ? args[1] : undefined }));
  if (args[1] === undefined || args[1] === 'B2.10') rows.push({ task: 'B2.10', acceptance: 'STEP-B2.10',
    operation: ['OP-001', 'OP-002'], direction: 'standalone-synthetic', status: 'passed-on-current-platform',
    integrations: ['claude', 'codex', 'opencode'], nativeWindows: 'PENDING', liveCommissioning: 'PENDING' });
  if (args[1] === undefined || ['B1.2a', 'B2.0'].includes(args[1])) rows.push({ task: 'B2.0', acceptance: 'STEP-B2.0',
    operation: ['OP-001', 'OP-002'], version: Object.keys(contractVersions), direction: 'standalone-synthetic', status: 'passed-on-current-platform' });
  const blockers = rows.filter(row => row.status === 'blocked-by-CF-007' || row.status === 'known-contract-conflict');
  const pending = rows.filter(row => ['pending-native-windows', 'pending-obligation'].includes(row.status));
  const result = blockers.length ? 'blocked' : pending.length ? 'pending' : 'passed-on-current-platform';
  console.log(JSON.stringify({ task: args[1] ?? 'B4.11', result, platform: process.platform,
    b4Closure: { status: blockers.length ? 'blocked-by-CF-007' : pending.length ? 'pending' : 'not-evaluated',
      reason: 'CF-007 (issue #33) blocks device paths on 11.0.97; native Windows and live commissioning remain pending.', blockers },
    variantPositions: { observed: rows.filter(row => row.case && row.status === 'passed').length,
      pending: rows.filter(row => row.status === 'pending-obligation').length },
    nativeWindows: 'PENDING', node: process.version,
    packageIntegritySha256: integrity, executable, sourceHashes,
    inputHashes: { catalogue: sha(readFileSync(join(root, 'test/fixtures/catalogue.json'))),
      lockfile: sha(readFileSync(join(root, 'pnpm-lock.yaml'))),
      credentials: sha(readFileSync(join(root, 'test/credentials.mjs'))),
      application: sha(readFileSync(join(root, 'test/application.mjs'))),
      reads: sha(readFileSync(join(root, 'test/reads.mjs'))),
      writes: sha(readFileSync(join(root, 'test/writes.ts'))),
      b4: sha(readFileSync(join(root, 'test/b4.ts'))),
      policyWrites: sha(readFileSync(join(root, 'test/policy-writes.ts'))),
      dnsTraffic: sha(readFileSync(join(root, 'test/dns-traffic-fixtures.ts'))),
      wifiVouchers: sha(readFileSync(join(root, 'test/wifi-vouchers.ts'))),
      hotspotGuests: sha(readFileSync(join(root, 'test/hotspot-guests.ts'))),
      guestDevices: sha(readFileSync(join(root, 'test/guest-devices.ts'))),
      bodyless: sha(readFileSync(join(root, 'test/bodyless.ts'))),
      variantCoverage: sha(readFileSync(join(root, 'test/variant-coverage.ts'))),
      protocolVariants: sha(readFileSync(join(root, 'test/protocol-variants.ts'))),
      variantObligations: sha(readFileSync(join(root, 'test/fixtures/variant-obligations.json'))),
      writeGuard: sha(readFileSync(join(root, 'test/fixtures/write-guard.ts'))) },
    timings, rows, futureTasks: 'unimplemented', liveMutationProbes: '32 unrun' }, null, 2));
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
