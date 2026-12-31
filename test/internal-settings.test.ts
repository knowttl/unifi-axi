import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decode } from '@toon-format/toon';
import examples from './fixtures/internal-settings.json' with { type: 'json' };

// The controller is a local stand-in that serves the examples in test/fixtures/internal-settings.json.
const root = fileURLToPath(new URL('..', import.meta.url));
const bin = join(root, 'dist', 'bin.js');
const siteUuid = '9361553d-e20d-45b8-a516-6948ab010011';
const envKeyName = 'UNIFI_AXI_TEST_INTERNAL_KEY';
const stubValue = 'synthetic-internal-value-999';
const switchMac = 'aa:bb:cc:00:00:10';
const laptop = 'aa:bb:cc:dd:ee:02';
const nas = 'aa:bb:cc:dd:ee:01';
const collections = Object.entries(examples.records) as [string, Collection][];

type Row = Record<string, unknown>;
interface Collection { command: string; existing: Row; builtIn?: Row; create: Row; update: Row }

let temporary: string;
let key: Buffer;
let cert: string;
let fingerprint: string;

before(() => {
  const build = spawnSync('pnpm', ['build'], { cwd: root, encoding: 'utf8', timeout: 60_000 });
  assert.ifError(build.error);
  assert.equal(build.status, 0, `${build.stdout}\n${build.stderr}`);
  temporary = mkdtempSync(join(tmpdir(), 'unifi-internal-set-'));
  chmodSync(temporary, 0o700);
  const result = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', 'server.key', '-out', 'server.crt', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost'], { cwd: temporary, encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  key = readFileSync(join(temporary, 'server.key'));
  cert = readFileSync(join(temporary, 'server.crt'), 'utf8');
  fingerprint = new X509Certificate(cert).fingerprint256.replaceAll(':', '').toLowerCase();
});

after(() => {
  if (temporary) rmSync(temporary, { recursive: true, force: true });
});

interface Options {
  version?: string;
  // Interrupts the connection after a change reaches the controller.
  dropMutation?: boolean;
  failMutationStatus?: number;
  // Leaves out of stored v2 records every field that holds its default, as a controller may.
  omitDefaults?: boolean;
  // Applies a change but answers a v1 update with no record.
  emptyUpdateReply?: boolean;
}

const defaultedFields = ['logging', 'exclude', 'pppoe_use_base_interface', 'kill_switch_enabled', 'next_hop',
  'invert_address', 'invert_port', 'firewall_group_ids', 'ports', 'port_ranges', 'domains', 'ip_addresses', 'ip_ranges', 'regions'];

function omitDefaulted(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(omitDefaulted);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([name, held]) => !defaultedFields.includes(name) || !(held === false || held === '' || (Array.isArray(held) && !held.length)))
    .map(([name, held]) => [name, omitDefaulted(held)]));
}

async function createController(t: test.TestContext, options: Options = {}) {
  const users = structuredClone(examples.users) as Row[];
  const devices = structuredClone(examples.devices) as Row[];
  const stored = (path: string, row: Row) => options.omitDefaults && !path.startsWith('/rest/') ? omitDefaulted(row) as Row : row;
  const records = new Map(collections.map(([path, entry]) =>
    [path, structuredClone([entry.existing, ...(entry.builtIn ? [entry.builtIn] : [])]).map(row => stored(path, row))]));
  const mutations: { method: string; path: string; body: Row | null }[] = [];
  const internalRequests: string[] = [];
  const state = { onRead: undefined as ((subpath: string) => void) | undefined };
  let nextId = 1;

  const server = createServer({ key, cert }, (request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      const path = new URL(request.url!, 'https://localhost').pathname;
      const send = (status: number, payload?: unknown) => {
        response.statusCode = status;
        response.setHeader('content-type', 'application/json');
        response.end(payload === undefined ? undefined : JSON.stringify(payload));
      };
      const ok = (data: unknown[]) => send(200, { meta: { rc: 'ok' }, data });
      const updated = (row: Row) => ok(options.emptyUpdateReply && request.method === 'PUT' ? [] : [row]);
      assert.equal(request.headers['x-api-key'], stubValue);
      if (path === '/proxy/network/integration/v1/info') return send(200, { applicationVersion: options.version ?? '11.1.61' });
      if (path === '/proxy/network/integration/v1/sites') {
        return send(200, { offset: 0, limit: 25, count: 1, totalCount: 1, data: [{ id: siteUuid, internalReference: 'default', name: 'Default' }] });
      }
      internalRequests.push(path);
      const v2 = path.startsWith('/proxy/network/v2/api/site/default/');
      const subpath = path.replace(v2 ? '/proxy/network/v2/api/site/default' : '/proxy/network/api/s/default', '');
      const method = request.method!;
      const body = text ? JSON.parse(text) as Row : null;
      if (method === 'GET') state.onRead?.(subpath);
      else {
        mutations.push({ method, path: subpath, body });
        if (options.dropMutation) return void response.destroy();
        if (options.failMutationStatus) return send(options.failMutationStatus, { meta: { rc: 'error', msg: 'api.err.Invalid' }, data: [] });
      }

      if (subpath === '/cmd/stamgr') {
        const user = users.find(row => row.mac === body!.mac)!;
        if (body!.cmd !== 'kick-sta') user.blocked = body!.cmd === 'block-sta';
        return ok([]);
      }
      if (subpath === '/rest/user' && method === 'GET') return ok(users);
      if (subpath.startsWith('/rest/user/')) {
        const user = users.find(row => row._id === subpath.slice('/rest/user/'.length))!;
        if (method === 'PUT') Object.assign(user, body);
        return updated(user);
      }
      if (subpath.startsWith('/stat/device/')) return ok(devices.filter(row => row.mac === subpath.slice('/stat/device/'.length)));
      if (subpath.startsWith('/rest/device/')) {
        const device = devices.find(row => row._id === subpath.slice('/rest/device/'.length))!;
        Object.assign(device, body);
        return updated(device);
      }

      const collection = [...records.keys()].find(prefix => subpath === prefix || subpath.startsWith(`${prefix}/`));
      if (!collection || v2 !== !collection.startsWith('/rest/')) return send(404, { message: 'Not found' });
      const rows = records.get(collection)!;
      const id = subpath.slice(collection.length + 1);
      const index = rows.findIndex(row => row._id === id);
      if (method === 'GET') return v2 ? send(200, rows) : ok(rows);
      if (method === 'POST') {
        const created = stored(collection, { ...body, _id: `66000000000000000000000${nextId++}` });
        rows.push(created);
        return v2 ? send(201, created) : ok([created]);
      }
      if (index < 0) return send(404, { message: 'Not found' });
      if (method === 'DELETE') {
        rows.splice(index, 1);
        return v2 ? send(204) : ok([]);
      }
      rows[index] = stored(collection, v2 ? { ...body } : { ...rows[index], ...body });
      return v2 ? send(200) : updated(rows[index]!);
    });
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const dir = mkdtempSync(join(temporary, 'case-'));
  chmodSync(dir, 0o700);
  const configPath = join(dir, 'config.json');
  mkdirSync(join(dir, 'journal'), { mode: 0o700 });
  const profile = {
    origin: `https://localhost:${(server.address() as AddressInfo).port}`,
    apiKey: { env: envKeyName },
    siteId: siteUuid,
    tls: { trustedCertificatePem: cert, peerFingerprintSha256: fingerprint, connectAddress: '127.0.0.1' },
  };
  function writeConfig(settings: Row = { internalApi: { enabled: true } }) {
    writeFileSync(configPath, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: { ...profile, ...settings } } }), { mode: 0o600 });
  }
  writeConfig();
  let bodies = 0;

  async function run(args: string[], expectedCode = 0, extraEnv: Record<string, string> = {}): Promise<Row> {
    const child = spawn(process.execPath, [bin, ...args], {
      cwd: dir,
      env: { ...process.env, HOME: dir, XDG_CONFIG_HOME: dir, XDG_STATE_HOME: dir, UNIFI_AXI_CONFIG: configPath,
        UNIFI_AXI_WRITE_LOG: join(dir, 'journal'), [envKeyName]: stubValue, ...extraEnv },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 15_000,
    });
    let stdout = '', stderr = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const [status] = await once(child, 'close');
    assert.equal(stderr, '', `${args.join(' ')}\n${stderr}`);
    assert.equal(status, expectedCode, `${args.join(' ')}\n${stdout}`);
    assert.equal(stdout.includes(stubValue), false, 'API key must be redacted');
    assert.equal(stdout.includes('synthetic-device-secret'), false, 'Device secrets must never be printed');
    return decode(stdout) as Row;
  }

  function body(value: unknown): string[] {
    const file = join(dir, `body-${bodies++}.json`);
    writeFileSync(file, JSON.stringify(value), { mode: 0o600 });
    return ['--body-file', file];
  }

  async function preview(args: string[]): Promise<Row> {
    return (await run(args)).preview as Row;
  }

  const execute = (args: string[], confirmation: unknown, requestId: string) =>
    [...args, '--execute', '--confirm', String(confirmation), '--request-id', requestId];

  async function apply(args: string[], requestId: string, expectedCode = 0): Promise<Row> {
    return run(execute(args, (await preview(args)).confirmation, requestId), expectedCode);
  }

  return { users, devices, records, mutations, internalRequests, state, writeConfig, run, body, preview, execute, apply };
}

type Controller = Awaited<ReturnType<typeof createController>>;
const outcome = (result: Row) => (result.write as Row).outcome;
const errorCode = (result: Row) => (result.error as Row).code;

function changeCommands(fx: Controller): string[][] {
  return [
    ['client', 'block', '--mac', nas],
    ['client', 'unblock', '--mac', laptop],
    ['client', 'reconnect', '--mac', nas],
    ['client', 'metadata', 'set', '--mac', nas, ...fx.body({ name: 'Storage' })],
    ['switch', 'port', 'set', '--device-mac', switchMac, '--port', '2', ...fx.body({ poe_mode: 'off' })],
    ['switch', 'port', 'reset', '--device-mac', switchMac, '--port', '3'],
    ...collections.flatMap(([, entry]) => {
      const words = entry.command.split(' ');
      const id = String(entry.existing._id);
      return [
        [...words, 'create', ...fx.body(entry.create)],
        [...words, 'update', '--id', id, ...fx.body(entry.update)],
        [...words, 'delete', '--id', id],
      ];
    }),
  ];
}

test('every new change command is off without the opt-in and sends no request', async t => {
  const fx = await createController(t);
  const commands = changeCommands(fx);
  const listed = (await fx.run(['commands'])).commands as Row[];
  const writes = listed.filter(row => row.apiSurface === 'internal' && row.effect === 'write' && !String(row.command).startsWith('client reservation '));
  assert.deepEqual(commands.map(args => args.slice(0, args.findIndex(arg => arg.startsWith('--'))).join(' ')).sort(),
    writes.map(row => row.command).sort());

  fx.writeConfig({ writes: { allowWrites: true } });
  for (const args of commands) {
    assert.equal(errorCode(await fx.run(args, 1)), 'INTERNAL_API_DISABLED', args.join(' '));
    assert.equal(errorCode(await fx.run(fx.execute(args, 'x', 'req-off'), 1)), 'INTERNAL_API_DISABLED', args.join(' '));
  }
  assert.deepEqual([fx.internalRequests, fx.mutations], [[], []]);
});

test('every new change command refuses a controller other than 11.1.61 before any internal request', async t => {
  const fx = await createController(t, { version: '11.0.97' });
  for (const args of changeCommands(fx)) {
    assert.equal(errorCode(await fx.run(args, 1)), 'UNVERIFIED_API_VERSION', args.join(' '));
  }
  assert.deepEqual([fx.internalRequests, fx.mutations], [[], []]);
});

test('write restrictions and hosted execution apply to the new change commands', async t => {
  const fx = await createController(t);
  const args = ['client', 'block', '--mac', nas];
  const confirmation = (await fx.preview(args)).confirmation;
  for (const [settings, env] of [
    [{ internalApi: { enabled: true, operations: ['unblockClient'] } }, {}],
    [{ internalApi: { enabled: true }, writes: { allowWrites: false } }, {}],
    [{ internalApi: { enabled: true } }, { UNIFI_AXI_READ_ONLY: '1' }],
    [{ internalApi: { enabled: true, allowWrites: true } }, { UNIFI_AXI_HOSTED: '1' }],
  ] as [Row, Record<string, string>][]) {
    fx.writeConfig(settings);
    assert.equal(errorCode(await fx.run(fx.execute(args, confirmation, 'req-denied'), 1, env)), 'WRITE_DENIED');
  }
  assert.equal(fx.mutations.length, 0);
});

test('block, unblock and reconnect send one command each and a repeat makes no second change', async t => {
  const fx = await createController(t);
  const block = ['client', 'block', '--mac', 'AA:BB:CC:DD:EE:01'];
  const preview = await fx.preview(block);
  assert.deepEqual([preview.method, preview.path, preview.body], ['POST', '/proxy/network/api/s/default/cmd/stamgr', { cmd: 'block-sta', mac: nas }]);
  assert.equal(fx.mutations.length, 0);

  assert.equal(outcome(await fx.run(fx.execute(block, preview.confirmation, 'req-block'))), 'verified');
  const replay = await fx.run(fx.execute(block, preview.confirmation, 'req-block'));
  assert.equal((replay.reconciliation as Row).readOnly, true);
  assert.equal(outcome(await fx.apply(block, 'req-block-again')), 'no-op');
  assert.equal(fx.mutations.length, 1);
  assert.equal(errorCode(await fx.run(fx.execute(['client', 'block', '--mac', laptop], preview.confirmation, 'req-block'), 1)), 'WRITE_BINDING_MISMATCH');

  assert.equal(outcome(await fx.apply(['client', 'unblock', '--mac', nas], 'req-unblock')), 'verified');
  const reconnect = ['client', 'reconnect', '--mac', nas];
  const confirmation = (await fx.preview(reconnect)).confirmation;
  assert.equal(outcome(await fx.run(fx.execute(reconnect, confirmation, 'req-kick'))), 'accepted');
  await fx.run(fx.execute(reconnect, confirmation, 'req-kick'));
  assert.deepEqual(fx.mutations.map(entry => entry.body!.cmd), ['block-sta', 'unblock-sta', 'kick-sta']);
  assert.equal(errorCode(await fx.run(['client', 'block', '--mac', 'aa:bb:cc:dd:ee:99'], 1)), 'NOT_FOUND');
});

test('client metadata reads show blocked state and a set writes only the alias and note', async t => {
  const fx = await createController(t);
  const blocked = await fx.run(['client', 'metadata', 'list', '--blocked']);
  assert.deepEqual([blocked.count, (blocked.clients as Row[])[0]!.mac], [1, laptop]);
  const shown = (await fx.run(['client', 'metadata', 'show', '--mac', nas])).client as Row;
  assert.deepEqual([shown.name, shown.note, shown.blocked, shown.last_seen], ['NAS', 'Primary storage', false, 1700003600]);

  const set = ['client', 'metadata', 'set', '--mac', nas, ...fx.body({ name: 'Storage' })];
  assert.equal(outcome(await fx.apply(set, 'req-name')), 'verified');
  assert.deepEqual(fx.mutations[0]!.body, { _id: '507f1f77bcf86cd799439011', name: 'Storage' });
  assert.equal(fx.users[0]!.note, 'Primary storage');
  assert.equal(outcome(await fx.apply(set, 'req-name-again')), 'no-op');
  assert.equal(errorCode(await fx.run(['client', 'metadata', 'set', '--mac', nas, ...fx.body({ blocked: true })], 1)), 'INVALID_ARGUMENT');
  assert.equal(fx.mutations.length, 1);
});

test('a switch port change keeps every other port and a reset removes only its own override', async t => {
  const fx = await createController(t);
  const original = structuredClone(examples.devices[0]!.port_overrides);
  const listed = await fx.run(['switch', 'port', 'list', '--device-mac', switchMac]);
  assert.equal(listed.count, 3);

  const set = ['switch', 'port', 'set', '--device-mac', switchMac, '--port', '1', ...fx.body({ poe_mode: 'off', autoneg: false, speed: 100 })];
  assert.equal(outcome(await fx.apply(set, 'req-port')), 'verified');
  assert.deepEqual(fx.mutations[0]!.body, { port_overrides: [{ ...original[0], poe_mode: 'off', autoneg: false, speed: 100 }, original[1]] });
  assert.equal(outcome(await fx.apply(set, 'req-port-again')), 'no-op');
  const replayed = await fx.run(['write', 'reconcile', '--request-id', 'req-port']);
  assert.equal((replayed.reconciliation as Row).outcome, 'verified');

  const added = ['switch', 'port', 'set', '--device-mac', switchMac, '--port', '2', ...fx.body({ isolation: true })];
  assert.equal(outcome(await fx.apply(added, 'req-port-new')), 'verified');
  assert.deepEqual((fx.devices[0]!.port_overrides as Row[]).map(entry => entry.port_idx), [1, 3, 2]);

  const reset = ['switch', 'port', 'reset', '--device-mac', switchMac, '--port', '3'];
  assert.equal(outcome(await fx.apply(reset, 'req-reset')), 'verified');
  assert.deepEqual((fx.devices[0]!.port_overrides as Row[]).map(entry => entry.port_idx), [1, 2]);
  assert.equal(outcome(await fx.apply(reset, 'req-reset-again')), 'no-op');
  assert.equal(fx.mutations.length, 3);

  for (const [port, change, code] of [
    ['9', { isolation: true }, 'NOT_FOUND'],
    ['2', { speed: 100 }, 'INVALID_ARGUMENT'],
    ['2', { port_idx: 1 }, 'INVALID_ARGUMENT'],
  ] as const) {
    assert.equal(errorCode(await fx.run(['switch', 'port', 'set', '--device-mac', switchMac, '--port', port, ...fx.body(change)], 1)), code);
  }
});

test('settings records are created, read, updated and deleted once each', async t => {
  for (const [path, entry] of collections) {
    const fx = await createController(t);
    const words = entry.command.split(' ');
    const id = String(entry.existing._id);
    const rows = () => fx.records.get(path)!;
    const listed = await fx.run([...words, 'list']);
    assert.equal(listed.count, rows().length, path);

    const create = [...words, 'create', ...fx.body(entry.create)];
    const created = await fx.apply(create, 'req-create');
    assert.equal(outcome(created), 'verified', path);
    const target = String((created.write as Row).target);
    assert.equal(((await fx.run([...words, 'show', '--id', target])).record as Row).id, target, path);
    assert.equal(outcome(await fx.apply(create, 'req-create-again')), 'no-op', path);

    const update = [...words, 'update', '--id', id, ...fx.body(entry.update)];
    assert.equal(outcome(await fx.apply(update, 'req-update')), 'verified', path);
    assert.deepEqual(rows()[0], { ...rows()[0], ...entry.existing, ...entry.update }, path);
    assert.equal(rows()[0]!.vendor_field, 'kept', path);
    assert.equal(outcome(await fx.apply(update, 'req-update-again')), 'no-op', path);

    const remove = [...words, 'delete', '--id', id];
    const confirmation = (await fx.preview(remove)).confirmation;
    assert.equal(outcome(await fx.run(fx.execute(remove, confirmation, 'req-delete'))), 'verified', path);
    await fx.run(fx.execute(remove, confirmation, 'req-delete'));
    assert.equal(errorCode(await fx.run(remove, 1)), 'NOT_FOUND', path);
    assert.deepEqual(fx.mutations.map(mutation => mutation.method), ['POST', 'PUT', 'DELETE'], path);
  }
});

test('a setting changed by someone else after the preview is not overwritten', async t => {
  for (const [path, entry] of collections) {
    const fx = await createController(t);
    const update = [...entry.command.split(' '), 'update', '--id', String(entry.existing._id), ...fx.body(entry.update)];
    const confirmation = (await fx.preview(update)).confirmation;
    fx.records.get(path)![0]!.vendor_field = 'changed elsewhere';
    assert.equal(errorCode(await fx.run(fx.execute(update, confirmation, 'req-stale'), 1)), 'CONFIRMATION_MISMATCH', path);
    assert.equal(fx.mutations.length, 0, path);
  }

  // Changed between the execution's own read and its send.
  const fx = await createController(t);
  const set = ['switch', 'port', 'set', '--device-mac', switchMac, '--port', '2', ...fx.body({ isolation: true })];
  const confirmation = (await fx.preview(set)).confirmation;
  let reads = 0;
  fx.state.onRead = subpath => {
    if (subpath.startsWith('/stat/device/') && ++reads === 2) (fx.devices[0]!.port_overrides as Row[])[1]!.name = 'Moved';
  };
  assert.equal(errorCode(await fx.run(fx.execute(set, confirmation, 'req-drift'), 1)), 'WRITE_DRIFT');
  assert.equal(fx.mutations.length, 0);
});

test('an interrupted change reports an unknown outcome and is never sent again', async t => {
  for (const args of [['client', 'block', '--mac', nas], ['nat', 'delete', '--id', '650000000000000000000001']]) {
    const fx = await createController(t, { dropMutation: true });
    const confirmation = (await fx.preview(args)).confirmation;
    for (const attempt of [1, 2]) {
      const result = await fx.run(fx.execute(args, confirmation, 'req-crash'), 1);
      assert.deepEqual([outcome(result), errorCode(result)], ['unknown', 'OUTCOME_UNKNOWN'], `attempt ${attempt}`);
    }
    assert.equal(outcome(await fx.run(['write', 'reconcile', '--request-id', 'req-crash'], 1)), 'unknown');
    assert.equal(fx.mutations.length, 1);
  }
});

test('a controller refusal is reported as rejected', async t => {
  const fx = await createController(t, { failMutationStatus: 400 });
  const create = ['port-forward', 'create', ...fx.body(examples.records['/rest/portforward'].create)];
  const result = await fx.apply(create, 'req-rejected', 1);
  assert.deepEqual([outcome(result), errorCode(result)], ['rejected', 'WRITE_REJECTED']);
});

test('invalid, duplicate and controller-managed changes are refused before any mutation', async t => {
  const fx = await createController(t);
  const { records } = examples;
  for (const [args, code] of [
    [['port-forward', 'create', ...fx.body({ ...records['/rest/portforward'].create, dst_port: '0' })], 'INVALID_ARGUMENT'],
    [['port-forward', 'create', ...fx.body({ name: 'No target', dst_port: '80' })], 'INVALID_ARGUMENT'],
    [['port-forward', 'create', ...fx.body({ ...records['/rest/portforward'].create, name: 'Web' })], 'NAME_CONFLICT'],
    [['route', 'static', 'create', ...fx.body({ name: 'Bad', 'static-route_type': 'nexthop-route', 'static-route_network': '10.50.0.0/24' })], 'INVALID_ARGUMENT'],
    [['route', 'traffic', 'create', ...fx.body({ ...records['/trafficroutes'].create, target_devices: [] })], 'INVALID_ARGUMENT'],
    [['route', 'traffic', 'update', '--id', '64e000000000000000000001', ...fx.body({ matching_target: 'IP' })], 'INVALID_ARGUMENT'],
    [['nat', 'create', ...fx.body({ type: 'DNAT', description: 'No match', in_interface: '65a1b2c3d4e5f60718293a4b', ip_address: '192.168.10.53' })], 'INVALID_ARGUMENT'],
    [['nat', 'delete', '--id', '650000000000000000000002'], 'PROTECTED_RECORD'],
    [['switch', 'port-profile', 'update', '--id', '64c000000000000000000002', ...fx.body({ isolation: true })], 'PROTECTED_RECORD'],
    [['switch', 'port-profile', 'update', '--id', '64c000000000000000000001', ...fx.body({})], 'INVALID_ARGUMENT'],
  ] as [string[], string][]) {
    assert.equal(errorCode(await fx.run(args, 1)), code, args.join(' '));
  }
  assert.equal(fx.mutations.length, 0);
});

test('a stored record the checks cannot read can still take an unrelated change', async t => {
  const fx = await createController(t);
  const rule = fx.records.get('/nat')![0]!;
  rule.source_filter = { filter_type: 'IID_AND_PORT', address: 'example' };
  const update = ['nat', 'update', '--id', String(rule._id), ...fx.body({ enabled: false })];
  assert.equal(outcome(await fx.apply(update, 'req-unrelated')), 'verified');
  assert.deepEqual(fx.records.get('/nat')![0]!.source_filter, { filter_type: 'IID_AND_PORT', address: 'example' });
});

const natId = '650000000000000000000001';
const trafficId = '64e000000000000000000001';
const lab = { type: 'MASQUERADE', description: 'Lab egress', out_interface: '65a1b2c3d4e5f60718293a4d' };
const streaming = { description: 'Streaming', matching_target: 'DOMAIN', network_id: '65a1b2c3d4e5f60718293a4b',
  domains: [{ domain: 'video.example' }], target_devices: [{ type: 'ALL_CLIENTS' }] };

test('rules whose defaulted fields the controller omits still match, stay unchanged and verify', async t => {
  const fx = await createController(t, { omitDefaults: true });
  const { records } = examples;
  for (const [words, id, matching, defaulted, path] of [
    [['nat'], natId, lab, { logging: false, exclude: false, source_filter: { filter_type: 'NONE' } }, '/nat'],
    [['route', 'traffic'], trafficId, streaming, { kill_switch_enabled: false, next_hop: '', domains: streaming.domains, ip_ranges: [] }, '/trafficroutes'],
  ] as const) {
    const sent = fx.mutations.length;
    assert.equal(outcome(await fx.apply([...words, 'create', ...fx.body(matching)], `req-match-${path.slice(1)}`)), 'no-op', path);
    assert.equal(outcome(await fx.apply([...words, 'update', '--id', id, ...fx.body(defaulted)], `req-same-${path.slice(1)}`)), 'no-op', path);
    assert.equal(fx.mutations.length, sent, path);

    const create = [...words, 'create', ...fx.body(records[path].create)];
    assert.equal(outcome(await fx.apply(create, `req-create-${path.slice(1)}`)), 'verified', path);
    assert.equal(outcome(await fx.apply(create, `req-again-${path.slice(1)}`)), 'no-op', path);
    const update = [...words, 'update', '--id', id, ...fx.body({ ...defaulted, enabled: false })];
    assert.equal(outcome(await fx.apply(update, `req-update-${path.slice(1)}`)), 'verified', path);
    assert.equal(fx.mutations.length, sent + 2, path);

    const next = [...words, 'update', '--id', id, ...fx.body({ enabled: true })];
    const confirmation = (await fx.preview(next)).confirmation;
    fx.records.get(path)![0]!.vendor_field = 'changed elsewhere';
    assert.equal(errorCode(await fx.run(fx.execute(next, confirmation, `req-stale-${path.slice(1)}`), 1)), 'CONFIRMATION_MISMATCH', path);
    assert.equal(fx.mutations.length, sent + 2, path);
  }
});

test('a sent setting the controller did not keep is not reported as verified', async t => {
  for (const [words, id, change, path, field] of [
    [['nat'], natId, { logging: true }, '/nat', 'logging'],
    [['route', 'traffic'], trafficId, { kill_switch_enabled: true }, '/trafficroutes', 'kill_switch_enabled'],
    [['route', 'traffic'], trafficId, { domains: [{ domain: 'video.example', ports: [443] }] }, '/trafficroutes', 'domains'],
  ] as const) {
    const fx = await createController(t, { omitDefaults: true });
    fx.state.onRead = () => {
      if (fx.mutations.length) delete fx.records.get(path)![0]![field];
    };
    const update = [...words, 'update', '--id', id, ...fx.body(change)];
    assert.equal(outcome(await fx.apply(update, 'req-dropped')), 'accepted', field);
  }
});

test('a new invalid value is refused on a stored record that already fails validation', async t => {
  const fx = await createController(t);
  const nat = fx.records.get('/nat')![0]!;
  nat.source_filter = { filter_type: 'IID_AND_PORT', address: 'example' };
  const traffic = fx.records.get('/trafficroutes')![0]!;
  traffic.target_devices = [{ type: 'FUTURE_TARGET' }, null];
  traffic.ip_addresses = [null];
  const forward = fx.records.get('/rest/portforward')![0]!;
  forward.dst_port = 'unknown';
  const route = fx.records.get('/rest/routing')![0]!;
  route['static-route_network'] = 'unknown';
  for (const [words, record, change] of [
    [['nat'], nat, { port: 'http' }],
    [['nat'], nat, { ip_address: '192.168.10.5' }],
    [['nat'], nat, { destination_filter: { filter_type: 'ADDRESS_AND_PORT', port: '0' } }],
    [['route', 'traffic'], traffic, { target_devices: [{ type: 'CLIENT' }] }],
    [['port-forward'], forward, { fwd_port: '0' }],
    [['port-forward'], forward, { dst_port: '70000' }],
    [['route', 'static'], route, { 'static-route_nexthop': 'gateway' }],
  ] as const) {
    const args = [...words, 'update', '--id', String(record._id), ...fx.body(change)];
    assert.equal(errorCode(await fx.run(args, 1)), 'INVALID_ARGUMENT', `${words.join(' ')} ${JSON.stringify(change)}`);
  }
  assert.equal(fx.mutations.length, 0);

  for (const [words, record] of [[['nat'], nat], [['route', 'traffic'], traffic], [['port-forward'], forward], [['route', 'static'], route]] as const) {
    const args = [...words, 'update', '--id', String(record._id), ...fx.body({ enabled: false })];
    assert.equal(outcome(await fx.apply(args, `req-unrelated-${words.join('-')}`)), 'verified', words.join(' '));
  }
});

test('static and traffic routes refuse the same malformed subnets', async t => {
  const fx = await createController(t);
  const { records } = examples;
  const staticRoute = (subnet: string) => ['route', 'static', 'create', ...fx.body({ ...records['/rest/routing'].create, 'static-route_network': subnet })];
  const trafficRoute = (subnet: string, version: string) => ['route', 'traffic', 'create',
    ...fx.body({ ...records['/trafficroutes'].create, ip_addresses: [{ ip_or_subnet: subnet, ip_version: version }] })];
  for (const [subnet, version] of [['10.40.0.0/24/extra', 'v4'], ['203.0.113.0/999', 'v4'], ['203.0.113.0/33', 'v4'],
    ['203.0.113.0/', 'v4'], ['2001:db8::/129', 'v6'], ['fe80::%eth0/64', 'v6']] as const) {
    assert.equal(errorCode(await fx.run(staticRoute(subnet), 1)), 'INVALID_ARGUMENT', `static ${subnet}`);
    assert.equal(errorCode(await fx.run(trafficRoute(subnet, version), 1)), 'INVALID_ARGUMENT', `traffic ${subnet}`);
  }
  for (const [subnet, version] of [['203.0.113.0/32', 'v4'], ['2001:db8::/128', 'v6']] as const) {
    await fx.preview(staticRoute(subnet));
    await fx.preview(trafficRoute(subnet, version));
  }
  await fx.preview(trafficRoute('203.0.113.7', 'v4'));
});

test('a v1 update answered without the record is unknown and is never sent again', async t => {
  const updates = [
    ['client', 'metadata', 'set', '--mac', nas],
    ['switch', 'port', 'set', '--device-mac', switchMac, '--port', '2'],
    ['switch', 'port', 'reset', '--device-mac', switchMac, '--port', '3'],
    ...collections.filter(([path]) => path.startsWith('/rest/')).map(([, entry]) =>
      [...entry.command.split(' '), 'update', '--id', String(entry.existing._id)]),
  ];
  const bodies: Row[] = [{ name: 'Storage' }, { isolation: true }, {},
    ...collections.filter(([path]) => path.startsWith('/rest/')).map(([, entry]) => entry.update as Row)];
  for (const [index, words] of updates.entries()) {
    const fx = await createController(t, { emptyUpdateReply: true });
    const args = [...words, ...(words.includes('reset') ? [] : fx.body(bodies[index]))];
    const confirmation = (await fx.preview(args)).confirmation;
    for (const attempt of [1, 2]) {
      const result = await fx.run(fx.execute(args, confirmation, 'req-empty'), 1);
      assert.deepEqual([outcome(result), errorCode(result)], ['unknown', 'OUTCOME_UNKNOWN'], `${args.join(' ')} attempt ${attempt}`);
    }
    assert.equal(fx.mutations.length, 1, args.join(' '));
  }
});
