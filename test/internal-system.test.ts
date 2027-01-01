import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import examples from './fixtures/internal-system.json' with { type: 'json' };
import { errorCode, internalHarness, outcome, type Request, type Row, type Send } from './internal-harness.ts';

// The controller is a local stand-in that serves the examples in test/fixtures/internal-system.json.
const start = internalHarness();
const [lan, wan, vpn] = ['660500000000000000000001', '660500000000000000000002', '660500000000000000000003'] as const;
const option = '660200000000000000000001';
const apMac = 'aa:bb:cc:00:00:20';
const helper = '660800000000000000000001';
const owner = '660800000000000000000002';
const backupName = 'autobackup_11.1.61_example.unf';
const collections = Object.entries(examples.records) as [string, Collection][];
// The example file omits password fields, which the repository secret scan reads as real credentials.
const [loginField, lineField, shellField] = ['x_password', 'x_wan_password', 'x_ssh_password'] as const;
Object.assign(examples.records['/rest/account'].existing, { [loginField]: 'synthetic-login-old' });
Object.assign(examples.records['/rest/account'].create, { [loginField]: 'synthetic-login-new' });
Object.assign(examples.networks[1]!, { [lineField]: 'synthetic-line-old' });
for (const record of [examples.settings.super_mgmt, examples.settings.mgmt]) Object.assign(record, { [shellField]: 'synthetic-ssh-value' });
const secrets = ['synthetic-radius-old', 'synthetic-radius-new', 'synthetic-login-old', 'synthetic-login-new', 'synthetic-line-old',
  'synthetic-line-new', 'synthetic-tunnel-key', 'synthetic-tunnel-new', 'synthetic-device-secret', 'synthetic-ssh-value'];
const named = ['upgradeDeviceFirmware', 'createVpnConfig', 'updateVpnConfig', 'deleteVpnConfig', 'createRadiusConfig', 'updateRadiusConfig',
  'deleteRadiusConfig', 'createRadiusUser', 'updateRadiusUser', 'deleteRadiusUser', 'restoreBackup', 'setAdminRole', 'revokeAdmin'];
const others = ['createApGroup', 'updateApGroup', 'deleteApGroup', 'createDhcpOption', 'updateDhcpOption', 'deleteDhcpOption',
  'setNetworkDhcpOption', 'clearNetworkDhcpOption', 'setDeviceRadio', 'setDeviceConfig', 'updateWanConfig', 'setThreatSettings', 'setCountryBlock',
  'createBackup', 'deleteBackup', 'setBackupSchedule', 'setAlerts', 'setSyslog'];
// An operations list allows only what it names, so this one names every later change command.
const allowAll = { internalApi: { enabled: true, operations: [...named, ...others] } };

interface Collection { command: string; existing: Row; builtIn?: Row; create: Row; update: Row }
interface Options {
  version?: string;
  // Interrupts the connection after a change reaches the controller.
  dropMutation?: boolean;
  // Accepts a firmware upgrade without finishing it.
  slowUpgrade?: boolean;
  // Values that no output may hold.
  hidden?: string[];
}

async function createController(t: TestContext, options: Options = {}) {
  const records = new Map(collections.map(([path, entry]) =>
    [path, structuredClone([entry.existing, ...(entry.builtIn ? [entry.builtIn] : [])]) as Row[]]));
  const networks = structuredClone(examples.networks) as Row[];
  records.set('/rest/networkconf', networks);
  const devices = structuredClone(examples.devices) as Row[];
  const settings = structuredClone(examples.settings) as Record<string, Row>;
  const backups = structuredClone(examples.backups) as Row[];
  const admins = structuredClone(examples.admins) as Row[];
  const mutations: { method: string; path: string; body: Row | null; raw: Buffer }[] = [];
  const state = { onRead: undefined as ((subpath: string) => void) | undefined };
  let nextId = 1;

  function route({ method, v2, subpath, body, raw }: Request, send: Send): void {
    const ok = (data: unknown[]) => send(200, { meta: { rc: 'ok' }, data });
    // These two commands only list, although the controller takes them as a POST.
    if (body?.cmd === 'list-backups') return ok(backups);
    if (body?.cmd === 'get-admins') return ok(admins);
    if (method === 'GET') state.onRead?.(subpath);
    else {
      mutations.push({ method, path: subpath, body, raw });
      if (options.dropMutation) return send(0);
    }

    if (subpath === '/cmd/backup') {
      if (body!.cmd === 'backup') return ok([{ url: '/dl/backup/example.unf' }]);
      backups.splice(backups.findIndex(row => row.filename === body!.filename), 1);
      return ok([]);
    }
    if (subpath === '/cmd/restore') return ok([]);
    if (subpath === '/cmd/sitemgr') {
      const index = admins.findIndex(row => row._id === body!.admin);
      if (body!.cmd === 'revoke-admin') admins.splice(index, 1);
      else Object.assign(admins[index]!, { role: body!.role, permissions: body!.permissions });
      return ok([]);
    }
    if (subpath === '/cmd/devmgr') {
      const device = devices.find(row => row.mac === body!.mac)!;
      if (!options.slowUpgrade) Object.assign(device, { version: device.upgrade_to_firmware, upgradable: false });
      return ok([]);
    }
    if (subpath === '/stat/device') return ok(devices);
    if (subpath.startsWith('/stat/device/')) return ok(devices.filter(row => row.mac === subpath.slice('/stat/device/'.length)));
    if (subpath.startsWith('/rest/device/')) {
      const device = devices.find(row => row._id === subpath.slice('/rest/device/'.length))!;
      return ok([Object.assign(device, body)]);
    }
    if (subpath.startsWith('/get/setting/')) return ok([settings[subpath.slice('/get/setting/'.length)]]);
    if (subpath.startsWith('/set/setting/')) return ok([Object.assign(settings[subpath.slice('/set/setting/'.length)]!, body)]);

    const collection = [...records.keys()].find(prefix => subpath === prefix || subpath.startsWith(`${prefix}/`));
    if (!collection || v2 !== (collection === '/apgroups')) return send(404, { message: 'Not found' });
    const rows = records.get(collection)!;
    const id = subpath.slice(collection.length + 1);
    const index = rows.findIndex(row => row._id === id);
    if (method === 'GET') return v2 ? send(200, rows) : ok(rows);
    if (method === 'POST') {
      const created = { ...body, _id: `67000000000000000000000${nextId++}` };
      rows.push(created);
      return v2 ? send(201, created) : ok([created]);
    }
    if (index < 0) return send(404, { message: 'Not found' });
    if (method === 'DELETE') {
      rows.splice(index, 1);
      return v2 ? send(204) : ok([]);
    }
    rows[index] = { ...rows[index], ...body };
    return v2 ? send(200, rows[index]) : ok([rows[index]]);
  }

  const controller = await start(t, route, { version: options.version, hidden: options.hidden ?? secrets });
  controller.writeConfig(allowAll);
  return { records, networks, devices, settings, backups, admins, mutations, state, ...controller };
}

type Controller = Awaited<ReturnType<typeof createController>>;

// Every change command from INT-039 on, with arguments that the examples accept.
function changeCommands(fx: Controller): string[][] {
  const vpnCreate = { name: 'Branch', purpose: 'site-vpn', vpn_type: 'ipsec-vpn', ipsec_peer_ip: '203.0.113.9' };
  return [
    ...collections.flatMap(([, entry]) => {
      const words = entry.command.split(' ');
      const id = String(entry.existing._id);
      return [
        [...words, 'create', ...fx.body(entry.create)],
        [...words, 'update', '--id', id, ...fx.body(entry.update)],
        [...words, 'delete', '--id', id],
      ];
    }),
    ['wan', 'config', 'update', '--id', wan, ...fx.body({ wan_failover_priority: 2 })],
    ['vpn', 'config', 'create', ...fx.body(vpnCreate)],
    ['vpn', 'config', 'update', '--id', vpn, ...fx.body({ local_port: 51821 })],
    ['vpn', 'config', 'delete', '--id', vpn],
    ['network', 'dhcp-option', 'set', '--network-id', lan, '--option-id', option, ...fx.body({ value: '192.168.10.7' })],
    ['network', 'dhcp-option', 'clear', '--network-id', lan, '--option-id', option],
    ['device', 'radio', 'set', '--device-mac', apMac, '--radio', 'na', ...fx.body({ channel: '44' })],
    ['device', 'config', 'set', '--device-mac', apMac, ...fx.body({ led_override: 'off' })],
    ['device', 'firmware', 'upgrade', '--device-mac', apMac],
    ['threat', 'set', ...fx.body({ ips_mode: 'ips' })],
    ['country-block', 'set', ...fx.body({ geo_ip_filtering_enabled: true, geo_ip_filtering_countries: 'AA,BB' })],
    ['backup', 'create'],
    ['backup', 'delete', '--filename', backupName],
    ['backup', 'restore', '--file', fx.file(Buffer.from([0, 255, 13, 10, 7]))],
    ['backup', 'schedule', 'set', ...fx.body({ autobackup_enabled: true })],
    ['admin', 'role', 'set', '--admin-id', helper, ...fx.body({ role: 'readonly' })],
    ['admin', 'role', 'revoke', '--admin-id', helper],
    ['alerts', 'set', ...fx.body({ alert_enabled: false })],
    ['syslog', 'set', ...fx.body({ enabled: true, ip: '192.168.10.8' })],
  ];
}

const commandName = (args: string[]) => {
  const flag = args.findIndex(arg => arg.startsWith('--'));
  return args.slice(0, flag < 0 ? undefined : flag).join(' ');
};

test('every command from INT-039 is off without the opt-in and sends no request', async t => {
  const fx = await createController(t);
  const listed = (await fx.run(['commands'])).commands as Row[];
  const added = listed.filter(row => row.apiSurface === 'internal' && Number(String(row.id).slice(4)) >= 39);
  const commands = changeCommands(fx);
  assert.deepEqual([...new Set(commands.map(commandName))].sort(), added.filter(row => row.effect === 'write').map(row => row.command).sort());

  fx.writeConfig({ writes: { allowWrites: true } });
  for (const args of commands) {
    assert.equal(errorCode(await fx.run(args, 1)), 'INTERNAL_API_DISABLED', args.join(' '));
    assert.equal(errorCode(await fx.run(fx.execute(args, 'x', 'req-off'), 1)), 'INTERNAL_API_DISABLED', args.join(' '));
  }
  for (const row of added.filter(row => row.effect === 'read')) {
    const words = String(row.command).split(' ');
    const flags = ((await fx.run([...words, '--help'])).flags as Row[]).filter(flag => flag.required)
      .flatMap(flag => [String(flag.name), '660000000000000000000001']);
    assert.equal(errorCode(await fx.run([...words, ...flags], 1)), 'INTERNAL_API_DISABLED', String(row.command));
  }
  assert.deepEqual([fx.internalRequests, fx.mutations], [[], []]);
});

test('every command from INT-039 refuses a controller other than 11.1.61 before any internal request', async t => {
  const fx = await createController(t, { version: '11.0.97' });
  for (const args of changeCommands(fx)) {
    assert.equal(errorCode(await fx.run(args, 1)), 'UNVERIFIED_API_VERSION', args.join(' '));
  }
  assert.deepEqual([fx.internalRequests, fx.mutations], [[], []]);
});

test('firmware, remote access, login and admin changes need their own name in internalApi.operations', async t => {
  const fx = await createController(t);
  const refused: Row[] = [
    { internalApi: { enabled: true } },
    { internalApi: { enabled: true, allowWrites: true } },
    { internalApi: { enabled: true }, writes: { allowWrites: true, operations: [...named] } },
    { internalApi: { enabled: true, operations: ['setClientReservation'] } },
  ];
  const guarded: string[] = [];
  const open: string[] = [];
  for (const args of changeCommands(fx)) {
    const help = await fx.run([...commandName(args).split(' '), '--help']);
    (help.namedOperation ? guarded : open).push(commandName(args));
    if (!help.namedOperation) continue;
    for (const settings of refused) {
      fx.writeConfig(settings);
      assert.equal(errorCode(await fx.run(fx.execute(args, 'x', 'req-unnamed'), 1)), 'WRITE_DENIED', args.join(' '));
    }
  }
  assert.deepEqual(fx.mutations, []);
  assert.deepEqual([...new Set(guarded)].sort(), [
    'admin role revoke', 'admin role set', 'backup restore', 'device firmware upgrade',
    'radius config create', 'radius config delete', 'radius config update', 'radius user create', 'radius user delete', 'radius user update',
    'vpn config create', 'vpn config delete', 'vpn config update']);

  // A hosted run that names only the DHCP reservation operations cannot run them either.
  fx.writeConfig({ internalApi: { enabled: true, allowWrites: true, operations: ['setClientReservation'] } });
  const upgrade = ['device', 'firmware', 'upgrade', '--device-mac', apMac];
  assert.equal(errorCode(await fx.run(fx.execute(upgrade, 'x', 'req-hosted'), 1, { UNIFI_AXI_HOSTED: '1' })), 'WRITE_DENIED');

  // The other changes keep the ordinary write setting.
  fx.writeConfig({ internalApi: { enabled: true } });
  assert.ok(open.includes('wan config update'));
  assert.equal(outcome(await fx.apply(['threat', 'set', ...fx.body({ ips_mode: 'ids' })], 'req-open')), 'verified');

  // Naming the one operation allows exactly it.
  fx.writeConfig({ internalApi: { enabled: true, operations: ['upgradeDeviceFirmware'] } });
  assert.equal(outcome(await fx.apply(upgrade, 'req-named')), 'verified');
});

test('new record groups are created, read, updated and deleted once each without printing secrets', async t => {
  for (const [path, entry] of collections) {
    const fx = await createController(t);
    const words = entry.command.split(' ');
    const id = String(entry.existing._id);
    const rows = () => fx.records.get(path)!;
    assert.equal((await fx.run([...words, 'list'])).count, rows().length, path);

    const create = [...words, 'create', ...fx.body(entry.create)];
    const created = await fx.apply(create, 'req-create');
    assert.equal(outcome(created), 'verified', path);
    const target = String((created.write as Row).target);
    assert.equal(((await fx.run([...words, 'show', '--id', target])).record as Row).id, target, path);
    assert.equal(outcome(await fx.apply(create, 'req-create-again')), 'no-op', path);

    const update = [...words, 'update', '--id', id, ...fx.body(entry.update)];
    assert.equal(outcome(await fx.apply(update, 'req-update')), 'verified', path);
    assert.deepEqual(rows()[0], { ...entry.existing, ...entry.update }, path);
    assert.equal(outcome(await fx.apply(update, 'req-update-again')), 'no-op', path);

    const remove = [...words, 'delete', '--id', id];
    const confirmation = (await fx.preview(remove)).confirmation;
    assert.equal(outcome(await fx.run(fx.execute(remove, confirmation, 'req-delete'))), 'verified', path);
    await fx.run(fx.execute(remove, confirmation, 'req-delete'));
    assert.equal(errorCode(await fx.run(remove, 1)), 'NOT_FOUND', path);
    assert.deepEqual(fx.mutations.map(mutation => mutation.method), ['POST', 'PUT', 'DELETE'], path);
  }
});

test('an access point group holding an entry that is not a MAC can still be compared and changed', async t => {
  const fx = await createController(t);
  const group = fx.records.get('/apgroups')![0]!;
  group.device_macs = [null, 'AA:BB:CC:00:00:20'];
  const create = ['ap-group', 'create', ...fx.body(examples.records['/apgroups'].create)];
  assert.equal(outcome(await fx.apply(create, 'req-create')), 'verified');
  const update = ['ap-group', 'update', '--id', String(group._id), ...fx.body({ name: 'First floor' })];
  assert.equal(outcome(await fx.apply(update, 'req-update')), 'verified');
  assert.deepEqual(fx.records.get('/apgroups')![0]!.device_macs, [null, 'AA:BB:CC:00:00:20']);
  assert.equal(outcome(await fx.apply(update, 'req-same')), 'no-op');
});

test('a WAN change keeps the stored password and reaches no other kind of network', async t => {
  const fx = await createController(t);
  assert.equal((await fx.run(['wan', 'config', 'list'])).count, 1);
  const update = ['wan', 'config', 'update', '--id', wan, ...fx.body({ wan_load_balance_type: 'weighted', wan_load_balance_weight: 30 })];
  assert.equal(outcome(await fx.apply(update, 'req-wan')), 'verified');
  assert.deepEqual([fx.networks[1]!.wan_load_balance_weight, fx.networks[1]![lineField]], [30, 'synthetic-line-old']);
  const password = ['wan', 'config', 'update', '--id', wan, ...fx.body({ [lineField]: 'synthetic-line-new' })];
  assert.equal(outcome(await fx.apply(password, 'req-wan-password')), 'verified');
  for (const id of [lan, vpn]) {
    assert.equal(errorCode(await fx.run(['wan', 'config', 'update', '--id', id, ...fx.body({ name: 'Taken over' })], 1)), 'NOT_FOUND');
  }
  assert.equal(errorCode(await fx.run(['wan', 'config', 'update', '--id', wan, ...fx.body({ wan_type: 'static' })], 1)), 'INVALID_ARGUMENT');
  assert.equal(fx.mutations.length, 2);
});

test('VPN configurations are managed apart from other networks and keep their kind', async t => {
  const fx = await createController(t);
  assert.equal((await fx.run(['vpn', 'config', 'list'])).count, 1);
  const create = ['vpn', 'config', 'create', ...fx.body({ name: 'Second', purpose: 'remote-user-vpn', vpn_type: 'wireguard-server',
    ip_subnet: '192.168.91.1/24', local_port: 51822, x_wireguard_private_key: 'synthetic-tunnel-new' })];
  assert.equal(outcome(await fx.apply(create, 'req-vpn')), 'verified');
  assert.equal(outcome(await fx.apply(create, 'req-vpn-again')), 'no-op');
  assert.equal(outcome(await fx.apply(['vpn', 'config', 'update', '--id', vpn, ...fx.body({ enabled: false })], 'req-off')), 'verified');
  assert.equal(outcome(await fx.apply(['vpn', 'config', 'delete', '--id', vpn], 'req-remove')), 'verified');
  assert.deepEqual(fx.networks.map(row => row.name), ['Home', 'Primary internet', 'Second']);
  const second = String(fx.networks[2]!._id);
  for (const [args, code] of [
    [['vpn', 'config', 'delete', '--id', lan], 'NOT_FOUND'],
    [['vpn', 'config', 'update', '--id', second, ...fx.body({ vpn_type: 'openvpn-server' })], 'INVALID_ARGUMENT'],
    [['vpn', 'config', 'create', ...fx.body({ name: 'Wrong', purpose: 'vpn-client', vpn_type: 'wireguard-server' })], 'INVALID_ARGUMENT'],
    [['vpn', 'config', 'create', ...fx.body({ name: 'Home', purpose: 'site-vpn', vpn_type: 'ipsec-vpn' })], 'NAME_CONFLICT'],
  ] as [string[], string][]) {
    assert.equal(errorCode(await fx.run(args, 1)), code, args.join(' '));
  }
});

test('custom DHCP option values are set and cleared on a network', async t => {
  const fx = await createController(t);
  const set = ['network', 'dhcp-option', 'set', '--network-id', lan, '--option-id', option, ...fx.body({ value: '192.168.10.7' })];
  assert.equal(outcome(await fx.apply(set, 'req-set')), 'verified');
  assert.equal(outcome(await fx.apply(set, 'req-set-again')), 'no-op');
  assert.deepEqual([fx.networks[0]![`dhcpd_user_option_${option}`], fx.networks[0]!.vendor_field], ['192.168.10.7', 'kept']);
  const listed = await fx.run(['network', 'dhcp-option', 'list', '--network-id', lan]);
  assert.deepEqual([(listed.options as Row[])[0]!.code, (listed.options as Row[])[0]!.value], ['150', '192.168.10.7']);

  const clear = ['network', 'dhcp-option', 'clear', '--network-id', lan, '--option-id', option];
  assert.equal(outcome(await fx.apply(clear, 'req-clear')), 'verified');
  assert.equal(outcome(await fx.apply(clear, 'req-clear-again')), 'no-op');
  assert.equal(fx.mutations.length, 2);
  for (const [network, value] of [[lan, 'not-an-address'], [wan, '192.168.10.7']] as const) {
    assert.equal(errorCode(await fx.run(['network', 'dhcp-option', 'set', '--network-id', network, '--option-id', option, ...fx.body({ value })], 1)), 'INVALID_ARGUMENT');
  }
});

test('a radio change keeps every other radio and a device change sends only what was named', async t => {
  const fx = await createController(t);
  const original = structuredClone(examples.devices[0]!.radio_table);
  assert.equal((await fx.run(['device', 'radio', 'list', '--device-mac', apMac])).count, 2);
  const radio = ['device', 'radio', 'set', '--device-mac', apMac, '--radio', 'na', ...fx.body({ channel: '44', tx_power_mode: 'custom', tx_power: '17' })];
  assert.equal(outcome(await fx.apply(radio, 'req-radio')), 'verified');
  assert.deepEqual(fx.mutations[0]!.body, { radio_table: [original[0], { ...original[1], channel: '44', tx_power_mode: 'custom', tx_power: '17' }] });
  assert.equal(outcome(await fx.apply(radio, 'req-radio-again')), 'no-op');
  // The stored 2.4 GHz channel is a number and its width is text.
  const same = ['device', 'radio', 'set', '--device-mac', apMac, '--radio', 'ng', ...fx.body({ channel: '6', ht: 20 })];
  assert.equal(outcome(await fx.apply(same, 'req-radio-same')), 'no-op');

  const config = ['device', 'config', 'set', '--device-mac', apMac, ...fx.body({ name: 'Landing AP', bandsteering_mode: 'prefer_5g' })];
  assert.equal(outcome(await fx.apply(config, 'req-config')), 'verified');
  assert.deepEqual(fx.mutations[1]!.body, { name: 'Landing AP', bandsteering_mode: 'prefer_5g' });
  assert.equal(outcome(await fx.apply(config, 'req-config-again')), 'no-op');
  assert.equal(fx.mutations.length, 2);
  assert.equal(errorCode(await fx.run(['device', 'radio', 'set', '--device-mac', apMac, '--radio', '6e', ...fx.body({ channel: '1' })], 1)), 'NOT_FOUND');
  assert.equal(errorCode(await fx.run(['device', 'radio', 'set', '--device-mac', apMac, '--radio', 'ng', ...fx.body({ tx_power_mode: 'custom' })], 1)), 'INVALID_ARGUMENT');
});

test('a firmware upgrade is sent once and is verified only when the device reports the new version', async t => {
  const upgrade = ['device', 'firmware', 'upgrade', '--device-mac', apMac];
  const fx = await createController(t, { slowUpgrade: true });
  assert.equal(((await fx.run(['device', 'firmware', 'list'])).devices as Row[])[0]!.upgrade_to_firmware, '1.1.0');
  const preview = await fx.preview(upgrade);
  assert.deepEqual([preview.path, preview.body], ['/proxy/network/api/s/default/cmd/devmgr', { cmd: 'upgrade', mac: apMac }]);
  assert.equal(outcome(await fx.run(fx.execute(upgrade, preview.confirmation, 'req-up'))), 'accepted');
  assert.equal(outcome(await fx.run(fx.execute(upgrade, preview.confirmation, 'req-up'))), 'accepted');
  fx.devices[0]!.state = 4;
  assert.equal(errorCode(await fx.run(upgrade, 1)), 'UPGRADE_IN_PROGRESS');
  Object.assign(fx.devices[0]!, { state: 1, version: '1.1.0', upgradable: false });
  const reconciled = await fx.run(['write', 'reconcile', '--request-id', 'req-up']);
  assert.equal((reconciled.reconciliation as Row).outcome, 'verified');
  assert.equal(outcome(await fx.apply(upgrade, 'req-up-again')), 'no-op');
  assert.equal(fx.mutations.length, 1);
});

test('site settings change only the named fields and hide the secrets stored beside them', async t => {
  const fx = await createController(t);
  for (const [words, change, key] of [
    [['threat'], { ips_mode: 'ips', ad_blocking_enabled: true }, 'ips'],
    [['country-block'], { geo_ip_filtering_enabled: true, geo_ip_filtering_countries: 'AA,BB' }, 'usg'],
    [['backup', 'schedule'], { autobackup_enabled: true, autobackup_max_files: 5 }, 'super_mgmt'],
    [['syslog'], { enabled: true, ip: '192.168.10.8', port: 514 }, 'rsyslogd'],
    [['alerts'], { alert_enabled: false }, 'mgmt'],
  ] as [string[], Row, keyof typeof examples.settings][]) {
    const set = [...words, 'set', ...fx.body(change)];
    assert.equal(outcome(await fx.apply(set, `req-${key}`)), 'verified', key);
    assert.deepEqual(fx.settings[key], { ...examples.settings[key], ...change }, key);
    assert.equal(outcome(await fx.apply(set, `req-again-${key}`)), 'no-op', key);
    const shown = (await fx.run([...words, 'show'])).setting as Row;
    assert.deepEqual(Object.fromEntries(Object.keys(change).map(name => [name, shown[name]])), change, key);
  }
  assert.equal(fx.mutations.length, 5);
  assert.equal(errorCode(await fx.run(['country-block', 'set', ...fx.body({ geo_ip_filtering_countries: '' })], 1)), 'INVALID_ARGUMENT');
});

test('backups are listed, created, deleted and restored from a file', async t => {
  const fx = await createController(t);
  assert.equal(((await fx.run(['backup', 'list'])).backups as Row[])[0]!.filename, backupName);
  assert.equal(fx.mutations.length, 0);

  const created = await fx.apply(['backup', 'create'], 'req-backup');
  assert.deepEqual([outcome(created), created.downloadPath], ['accepted', '/dl/backup/example.unf']);
  assert.deepEqual(fx.mutations[0]!.body, { cmd: 'backup', days: 0 });

  const remove = ['backup', 'delete', '--filename', backupName];
  const confirmation = (await fx.preview(remove)).confirmation;
  assert.equal(outcome(await fx.run(fx.execute(remove, confirmation, 'req-remove'))), 'verified');
  await fx.run(fx.execute(remove, confirmation, 'req-remove'));
  assert.equal(errorCode(await fx.run(remove, 1)), 'NOT_FOUND');

  const content = Buffer.from([0, 255, 13, 10, 7]);
  const restore = ['backup', 'restore', '--file', fx.file(content)];
  assert.equal(outcome(await fx.apply(restore, 'req-restore')), 'accepted');
  const uploaded = fx.mutations[2]!;
  assert.equal(uploaded.path, '/cmd/restore');
  assert.ok(uploaded.raw.includes(content));
  assert.equal(fx.mutations.length, 3);
  assert.equal(errorCode(await fx.run(['backup', 'restore', '--file', 'relative.unf'], 1)), 'INVALID_ARGUMENT');
});

test('admin roles are changed and revoked, and a super admin is protected', async t => {
  const fx = await createController(t);
  assert.equal((await fx.run(['admin', 'role', 'list'])).count, 2);
  const demote = ['admin', 'role', 'set', '--admin-id', helper, ...fx.body({ role: 'readonly' })];
  assert.equal(outcome(await fx.apply(demote, 'req-role')), 'verified');
  assert.deepEqual(fx.mutations[0]!.body, { cmd: 'grant-admin', admin: helper, role: 'readonly', permissions: ['API_DEVICE_ADOPT'] });
  assert.equal(outcome(await fx.apply(demote, 'req-role-again')), 'no-op');
  assert.equal(outcome(await fx.apply(['admin', 'role', 'revoke', '--admin-id', helper], 'req-revoke')), 'verified');
  assert.equal(errorCode(await fx.run(['admin', 'role', 'revoke', '--admin-id', owner], 1)), 'PROTECTED_RECORD');
  assert.equal(fx.mutations.length, 2);
});

test('a new setting changed by someone else after the preview is not overwritten', async t => {
  for (const [args, change] of [
    [['threat', 'set'], (fx: Controller) => { fx.settings.ips!.vendor_field = 'changed elsewhere'; }],
    [['wan', 'config', 'update', '--id', wan], (fx: Controller) => { fx.networks[1]!.vendor_field = 'changed elsewhere'; }],
    [['device', 'radio', 'set', '--device-mac', apMac, '--radio', 'na'], (fx: Controller) => { (fx.devices[0]!.radio_table as Row[])[0]!.channel = 11; }],
    [['network', 'dhcp-option', 'set', '--network-id', lan, '--option-id', option], (fx: Controller) => { fx.networks[0]!.name = 'Renamed'; }],
  ] as const) {
    const fx = await createController(t);
    const bodies: Record<string, Row> = { threat: { ips_mode: 'ips' }, wan: { wan_failover_priority: 2 }, device: { channel: '44' }, network: { value: '192.168.10.7' } };
    const full = [...args, ...fx.body(bodies[args[0]])];
    const confirmation = (await fx.preview(full)).confirmation;
    change(fx);
    assert.equal(errorCode(await fx.run(fx.execute(full, confirmation, 'req-stale'), 1)), 'CONFIRMATION_MISMATCH', args.join(' '));
    assert.equal(fx.mutations.length, 0, args.join(' '));
  }

  // Changed between the execution's own read and its send.
  const fx = await createController(t);
  const set = ['threat', 'set', ...fx.body({ ips_mode: 'ips' })];
  const confirmation = (await fx.preview(set)).confirmation;
  let reads = 0;
  fx.state.onRead = subpath => {
    if (subpath === '/get/setting/ips' && ++reads === 2) fx.settings.ips!.restrict_torrents = true;
  };
  assert.equal(errorCode(await fx.run(fx.execute(set, confirmation, 'req-drift'), 1)), 'WRITE_DRIFT');
  assert.equal(fx.mutations.length, 0);
});

test('an interrupted new change reports an unknown outcome and is never sent again', async t => {
  for (const args of [['device', 'firmware', 'upgrade', '--device-mac', apMac], ['vpn', 'config', 'delete', '--id', vpn], ['backup', 'create']]) {
    const fx = await createController(t, { dropMutation: true });
    const confirmation = (await fx.preview(args)).confirmation;
    for (const attempt of [1, 2]) {
      const result = await fx.run(fx.execute(args, confirmation, 'req-crash'), 1);
      assert.deepEqual([outcome(result), errorCode(result)], ['unknown', 'OUTCOME_UNKNOWN'], `${args.join(' ')} attempt ${attempt}`);
    }
    assert.equal(fx.mutations.length, 1, args.join(' '));
  }
});

test('WAN, VPN and syslog addresses refuse out of range octets and keep their empty and any values', async t => {
  const fx = await createController(t);
  const changes: [string[], string, string[]][] = [
    [['wan', 'config', 'update', '--id', wan], 'wan_dns1', ['', '203.0.113.5']],
    [['vpn', 'config', 'update', '--id', vpn], 'ipsec_local_ip', ['any', '203.0.113.5']],
    [['vpn', 'config', 'update', '--id', vpn], 'dhcpd_start', ['', '203.0.113.5']],
    [['syslog', 'set'], 'ip', ['', '203.0.113.5']],
  ];
  for (const [words, field, accepted] of changes) {
    for (const value of ['203.0.113.256', '999.999.999.999']) {
      assert.equal(errorCode(await fx.run([...words, ...fx.body({ [field]: value })], 1)), 'INVALID_ARGUMENT', `${field} ${value}`);
    }
    for (const value of accepted) await fx.preview([...words, ...fx.body({ [field]: value })]);
  }
  assert.equal(fx.mutations.length, 0);
});

test('with showSecrets on, reads reveal vendor secrets while previews and receipts stay redacted', async t => {
  // The harness refuses any output that holds a listed value.
  const hidden = [...secrets];
  const fx = await createController(t, { hidden });
  fx.writeConfig({ ...allowAll, showSecrets: true });
  const changes = [
    { words: ['radius', 'config'], path: '/rest/radiusprofile', field: 'auth_servers', stored: 'synthetic-radius-old',
      value: [{ ip: '192.168.10.9', x_secret: 'synthetic-radius-new' }] },
    { words: ['radius', 'user'], path: '/rest/account', field: loginField, stored: 'synthetic-login-old', value: 'synthetic-login-new' },
    { words: ['wan', 'config'], path: '/rest/networkconf', id: wan, field: lineField, stored: 'synthetic-line-old', value: 'synthetic-line-new' },
    { words: ['vpn', 'config'], path: '/rest/networkconf', id: vpn, field: 'x_wireguard_private_key', stored: 'synthetic-tunnel-key',
      value: 'synthetic-tunnel-new' },
  ].map(change => ({ ...change, id: change.id ?? String(fx.records.get(change.path)![0]!._id) }));

  hidden.length = 0;
  for (const { words, id, field, stored } of changes) {
    for (const args of [[...words, 'list'], [...words, 'show', '--id', id]]) {
      const read = await fx.run(args);
      assert.equal(JSON.stringify(read).includes(stored), true, `${args.join(' ')} ${field}`);
      assert.equal(read.secrets, undefined, args.join(' '));
    }
  }

  hidden.push(...secrets);
  for (const [index, { words, id, field, value }] of changes.entries()) {
    const args = [...words, 'update', '--id', id, ...fx.body({ [field]: value })];
    const preview = await fx.preview(args);
    for (const side of ['body', 'currentState']) assert.match(JSON.stringify(preview[side]), /\[REDACTED\]/, `${words.join(' ')} ${side}`);
    assert.equal(outcome(await fx.run(fx.execute(args, preview.confirmation, `req-shown-${index}`))), 'verified', words.join(' '));
    await fx.run(['write', 'show', '--request-id', `req-shown-${index}`]);
    await fx.run(['write', 'reconcile', '--request-id', `req-shown-${index}`]);
  }
  assert.equal(fx.mutations.length, changes.length);
});
