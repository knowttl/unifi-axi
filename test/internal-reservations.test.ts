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

const root = fileURLToPath(new URL('..', import.meta.url));
const bin = join(root, 'dist', 'bin.js');
const siteUuid = '9361553d-e20d-45b8-a516-6948ab010011';
const siteRef = 'default';
const existingUserId = '507f1f77bcf86cd799439011';
const secondUserId = '507f1f77bcf86cd799439022';
const lanNetworkId = '65a1b2c3d4e5f60718293a4b';
const iotNetworkId = '65a1b2c3d4e5f60718293a4c';
const envKeyName = 'UNIFI_AXI_TEST_INTERNAL_KEY';
const syntheticApiKey = 'synthetic-internal-api-key-999';

type Row = Record<string, unknown>;

let temporary: string;
let key: Buffer;
let cert: string;
let fingerprint: string;

before(() => {
  const build = spawnSync('pnpm', ['build'], { cwd: root, encoding: 'utf8', timeout: 60_000 });
  assert.ifError(build.error);
  assert.equal(build.status, 0, `${build.stdout}\n${build.stderr}`);

  temporary = mkdtempSync(join(tmpdir(), 'unifi-internal-res-'));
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

interface RecordedRequest {
  method: string;
  path: string;
  body: string;
}

interface FixtureOptions {
  version?: string;
  siteRef?: string;
  initialUsers?: Row[];
  initialNetworks?: Row[];
  rawUsersPayload?: unknown;
  failMutationStatus?: number;
  failMutationBody?: unknown;
  failReadStatus?: number;
  failReadBody?: unknown;
  readBackOverrideIp?: string;
}

async function createController(t: test.TestContext, options: FixtureOptions = {}) {
  const version = options.version ?? '11.1.61';
  const activeSiteRef = options.siteRef ?? siteRef;
  const users: Row[] = (options.initialUsers ?? [
    {
      _id: existingUserId,
      mac: 'aa:bb:cc:dd:ee:01',
      site_id: '507f1f77bcf86cd799439000',
      name: 'NAS',
      hostname: 'nas-box',
      note: 'Primary storage',
      use_fixedip: true,
      fixed_ip: '192.168.10.50',
      network_id: lanNetworkId,
    },
    {
      _id: secondUserId,
      mac: 'aa:bb:cc:dd:ee:02',
      site_id: '507f1f77bcf86cd799439000',
      name: 'Laptop',
      hostname: 'work-laptop',
      note: 'Keep this note intact',
      noted: true,
      blocked: false,
      usergroup_id: '507f1f77bcf86cd7994390aa',
      oui: 'SyntheticCorp',
      first_seen: 1700000000,
      last_seen: 1700003600,
      local_dns_record_enabled: true,
      local_dns_record: 'laptop.lan.example',
      is_guest: false,
      use_fixedip: false,
    },
  ]).map(row => structuredClone(row));

  const networks: Row[] = (options.initialNetworks ?? [
    {
      _id: lanNetworkId,
      name: 'LAN',
      purpose: 'corporate',
      ip_subnet: '192.168.10.1/24',
      dhcpd_enabled: true,
    },
    {
      _id: iotNetworkId,
      name: 'IoT',
      purpose: 'corporate',
      ip_subnet: '10.20.0.1/24',
      dhcpd_enabled: true,
    },
  ]).map(row => structuredClone(row));

  const requests: RecordedRequest[] = [];
  let mutationCount = 0;

  const server = createServer({ key, cert }, (request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', () => {
      const bodyText = Buffer.concat(chunks).toString('utf8');
      const url = new URL(request.url!, 'https://localhost');
      requests.push({ method: request.method!, path: url.pathname, body: bodyText });
      assert.equal(request.headers['x-api-key'], syntheticApiKey);
      response.setHeader('content-type', 'application/json');

      if (url.pathname === '/proxy/network/integration/v1/info') {
        response.end(JSON.stringify({ applicationVersion: version }));
        return;
      }
      if (url.pathname === '/proxy/network/integration/v1/sites') {
        response.end(JSON.stringify({
          offset: 0, limit: 25, count: 1, totalCount: 1,
          data: [{ id: siteUuid, internalReference: activeSiteRef, name: 'Default' }],
        }));
        return;
      }

      const internalUserBase = `/proxy/network/api/s/${activeSiteRef}/rest/user`;
      const internalNetworkBase = `/proxy/network/api/s/${activeSiteRef}/rest/networkconf`;

      if (url.pathname === internalNetworkBase && request.method === 'GET') {
        response.end(JSON.stringify({ meta: { rc: 'ok' }, data: networks }));
        return;
      }

      if (url.pathname === internalUserBase && request.method === 'GET') {
        if (options.failReadStatus) {
          response.statusCode = options.failReadStatus;
          response.end(JSON.stringify(options.failReadBody ?? { meta: { rc: 'error', msg: `api.err.ReadFailed ${syntheticApiKey}` }, data: [] }));
          return;
        }
        if (options.rawUsersPayload !== undefined) {
          response.end(JSON.stringify(options.rawUsersPayload));
          return;
        }
        response.end(JSON.stringify({ meta: { rc: 'ok' }, data: users }));
        return;
      }
      if (url.pathname.startsWith(`${internalUserBase}/`) && request.method === 'GET') {
        const id = url.pathname.slice(`${internalUserBase}/`.length).toLowerCase();
        const found = users.find(row => String(row._id).toLowerCase() === id);
        if (!found) {
          response.statusCode = 404;
          response.end(JSON.stringify({ meta: { rc: 'error', msg: 'api.err.ObjectNotFound' }, data: [] }));
          return;
        }
        const readRow = options.readBackOverrideIp
          ? { ...found, fixed_ip: options.readBackOverrideIp }
          : found;
        response.end(JSON.stringify({ meta: { rc: 'ok' }, data: [readRow] }));
        return;
      }
      if (url.pathname.startsWith(`${internalUserBase}/`) && request.method === 'PUT') {
        mutationCount++;
        if (options.failMutationStatus) {
          response.statusCode = options.failMutationStatus;
          response.end(JSON.stringify(options.failMutationBody ?? { message: `Injected failure ${syntheticApiKey}` }));
          return;
        }
        const id = url.pathname.slice(`${internalUserBase}/`.length).toLowerCase();
        const idx = users.findIndex(row => String(row._id).toLowerCase() === id);
        if (idx < 0) {
          response.statusCode = 404;
          response.end(JSON.stringify({ meta: { rc: 'error', msg: 'api.err.ObjectNotFound' }, data: [] }));
          return;
        }
        const payload = JSON.parse(bodyText) as Row;
        users[idx] = { ...users[idx], ...payload };
        response.end(JSON.stringify({ meta: { rc: 'ok' }, data: [users[idx]] }));
        return;
      }

      response.statusCode = 404;
      response.end(JSON.stringify({ message: 'Not found' }));
    });
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const port = (server.address() as AddressInfo).port;
  const dir = mkdtempSync(join(temporary, 'case-'));
  chmodSync(dir, 0o700);
  const configPath = join(dir, 'config.json');
  const journalDir = join(dir, 'journal');
  mkdirSync(journalDir, { mode: 0o700 });

  const baseProfile = {
    origin: `https://localhost:${port}`,
    apiKey: { env: envKeyName },
    siteId: siteUuid,
    tls: {
      trustedCertificatePem: cert,
      peerFingerprintSha256: fingerprint,
      connectAddress: '127.0.0.1',
    },
  };

  function writeConfig(profiles: Record<string, unknown>, defaultProfile = 'lab') {
    writeFileSync(configPath, `${JSON.stringify({ version: 1, defaultProfile, profiles }, null, 2)}\n`, { mode: 0o600 });
  }

  function writeBodyFile(name: string, body: unknown): string {
    const filePath = join(dir, name);
    writeFileSync(filePath, `${JSON.stringify(body, null, 2)}\n`, { mode: 0o600 });
    return filePath;
  }

  async function runCli(args: string[], expectedCode = 0, extraEnv: Record<string, string> = {}): Promise<Row> {
    const child = spawn(process.execPath, [bin, ...args], {
      cwd: dir,
      env: {
        ...process.env,
        HOME: dir,
        XDG_CONFIG_HOME: dir,
        XDG_STATE_HOME: dir,
        UNIFI_AXI_CONFIG: configPath,
        UNIFI_AXI_WRITE_LOG: journalDir,
        [envKeyName]: syntheticApiKey,
        ...extraEnv,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 15_000,
    });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const [status, signal] = await once(child, 'close');
    assert.equal(signal, null, `${args.join(' ')}\n${stdout}${stderr}`);
    assert.equal(stderr, '', `Unexpected stderr for ${args.join(' ')}: ${stderr}`);
    assert.equal(status, expectedCode, `${args.join(' ')}\n${stdout}`);
    assert.equal(stdout.includes(syntheticApiKey), false, 'API key must be redacted from CLI output');
    return decode(stdout) as Row;
  }

  return {
    baseProfile,
    users,
    requests,
    getMutationCount: () => mutationCount,
    writeConfig,
    writeBodyFile,
    runCli,
  };
}

test('official-only mode refuses internal commands with opt-in guidance before any network call and labels them unofficial', async t => {
  const fx = await createController(t);
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      writes: { allowWrites: true, operations: ['setClientReservation', 'clearClientReservation'] },
    },
  });

  // Discovery labels every official and internal operation with its effect and unofficial flag.
  const discovery = await fx.runCli(['commands'], 0);
  assert.equal(discovery.count, 117);
  const rows = discovery.commands as Row[];
  assert.equal(rows.filter(entry => entry.apiSurface === 'official').length, 79);
  assert.deepEqual(rows.filter(entry => String(entry.command).startsWith('client reservation ')).map(({ id, command, effect, versions, unofficial }) => [id, command, effect, versions, unofficial]), [
    ['INT-001', 'client reservation list', 'read', ['11.1.61'], true],
    ['INT-002', 'client reservation show', 'read', ['11.1.61'], true],
    ['INT-003', 'client reservation set', 'write', ['11.1.61'], true],
    ['INT-004', 'client reservation clear', 'write', ['11.1.61'], true],
  ]);

  // Help clearly labels internal commands as unofficial and explains how to opt in.
  for (const subcommand of ['list', 'show', 'set', 'clear']) {
    const help = await fx.runCli(['client', 'reservation', subcommand, '--help'], 0);
    assert.equal(help.apiSurface, 'internal');
    assert.equal(help.unofficial, true);
    assert.match(String(help.optIn), /internalApi\.enabled|internalApi": \{ "enabled": true \}/);
  }

  // Official info works normally.
  const info = await fx.runCli(['info'], 0);
  assert.equal((info.information as Row).applicationVersion, '11.1.61');
  assert.equal(fx.requests.length, 1);

  // Internal commands refuse with INTERNAL_API_DISABLED, explain how to turn on, and send zero HTTP requests.
  const beforeCount = fx.requests.length;
  const bodyFile = fx.writeBodyFile('set.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.60',
    network_id: lanNetworkId,
  });
  for (const args of [
    ['client', 'reservation', 'list'],
    ['client', 'reservation', 'show', '--mac', 'aa:bb:cc:dd:ee:01'],
    ['client', 'reservation', 'set', '--body-file', bodyFile],
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01'],
  ]) {
    const refused = await fx.runCli(args, 1);
    assert.equal(refused.apiSurface, 'internal');
    assert.equal(refused.unofficial, true);
    assert.equal((refused.error as Row).code, 'INTERNAL_API_DISABLED');
    assert.match(String((refused.error as Row).message), /internalApi.*enabled.*true/);
    assert.ok(Array.isArray(refused.help) && (refused.help as string[]).some(line => line.includes('internalApi')));
  }
  assert.equal(fx.requests.length, beforeCount, 'Disabled internal API must send zero network requests');
});

test('internal adapter fails closed with UNVERIFIED_API_VERSION on unpinned controller versions', async t => {
  for (const version of ['10.6.109', '11.0.97', '12.0.0']) {
    const fx = await createController(t, { version });
    fx.writeConfig({
      lab: {
        ...fx.baseProfile,
        internalApi: { enabled: true, allowWrites: true, operations: ['setClientReservation', 'clearClientReservation'] },
      },
    });
    const bodyFile = fx.writeBodyFile('set.json', {
      mac: 'aa:bb:cc:dd:ee:02',
      fixed_ip: '192.168.10.60',
      network_id: lanNetworkId,
    });

    for (const args of [
      ['client', 'reservation', 'list'],
      ['client', 'reservation', 'show', '--mac', 'aa:bb:cc:dd:ee:01'],
      ['client', 'reservation', 'set', '--body-file', bodyFile],
      ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01'],
    ]) {
      const refused = await fx.runCli(args, 1);
      assert.equal(refused.apiSurface, 'internal');
      assert.equal(refused.unofficial, true);
      assert.equal((refused.error as Row).code, 'UNVERIFIED_API_VERSION', `${args.join(' ')} on ${version}`);
    }
    assert.equal(
      fx.requests.some(req => req.path.startsWith('/proxy/network/api/')),
      false,
      `Unverified version ${version} must never call /proxy/network/api/`,
    );
  }
});

test('internal reservation reads label output unofficial, filter correctly, and never report unexpected shapes as empty', async t => {
  const fx = await createController(t);
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      internalApi: { enabled: true },
    },
  });

  const listed = await fx.runCli(['client', 'reservation', 'list'], 0);
  assert.equal(listed.apiSurface, 'internal');
  assert.equal(listed.unofficial, true);
  assert.equal(listed.siteReference, siteRef);
  assert.equal(listed.count, 1);
  assert.equal(((listed.reservations as Row[])[0]!).mac, 'aa:bb:cc:dd:ee:01');
  assert.equal(((listed.reservations as Row[])[0]!).fixed_ip, '192.168.10.50');

  const listedAll = await fx.runCli(['client', 'reservation', 'list', '--all'], 0);
  assert.equal(listedAll.count, 2);

  const shownByMac = await fx.runCli(['client', 'reservation', 'show', '--mac', 'AA:BB:CC:DD:EE:01'], 0);
  assert.equal(shownByMac.apiSurface, 'internal');
  assert.equal(shownByMac.unofficial, true);
  assert.equal((shownByMac.reservation as Row).id, existingUserId);

  const shownById = await fx.runCli(['client', 'reservation', 'show', '--user-id', existingUserId], 0);
  assert.equal((shownById.reservation as Row).fixed_ip, '192.168.10.50');

  const missing = await fx.runCli(['client', 'reservation', 'show', '--mac', 'ff:ff:ff:ff:ff:ff'], 1);
  assert.equal((missing.error as Row).code, 'NOT_FOUND');

  // Unexpected response shapes must fail closed with RESPONSE_INVALID, never count: 0.
  for (const [label, rawUsersPayload] of [
    ['rc error', { meta: { rc: 'error' }, data: [] }],
    ['empty object', {}],
    ['bare array', []],
    ['missing data', { meta: { rc: 'ok' } }],
    ['null data', { meta: { rc: 'ok' }, data: null }],
    ['malformed row', { meta: { rc: 'ok' }, data: [{ unexpected: true }] }],
  ] as const) {
    const badFx = await createController(t, { rawUsersPayload });
    badFx.writeConfig({ lab: { ...badFx.baseProfile, internalApi: { enabled: true } } });
    const invalid = await badFx.runCli(['client', 'reservation', 'list'], 1);
    assert.equal((invalid.error as Row).code, 'RESPONSE_INVALID', label);
    assert.equal(invalid.reservations, undefined, `${label} must not report reservations`);
  }
});

test('set, change, and clear modify only reservation fields and leave every other stored client field untouched', async t => {
  const fx = await createController(t);
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      internalApi: { enabled: true },
    },
  });

  const stripReservationFields = (row: Row) => {
    const copy = structuredClone(row);
    delete copy.use_fixedip;
    delete copy.fixed_ip;
    delete copy.network_id;
    return copy;
  };
  const originalOtherFields = stripReservationFields(fx.users[1]!);

  // 1. Set reservation on Laptop (aa:bb:cc:dd:ee:02).
  const setFile = fx.writeBodyFile('set.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.60',
    network_id: lanNetworkId,
  });
  const setPreview = await fx.runCli(['client', 'reservation', 'set', '--body-file', setFile], 0);
  assert.equal(setPreview.apiSurface, 'internal');
  assert.equal(setPreview.unofficial, true);
  assert.deepEqual((setPreview.preview as Row).body, {
    _id: secondUserId,
    use_fixedip: true,
    fixed_ip: '192.168.10.60',
    network_id: lanNetworkId,
  });
  const setExec = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', setFile, '--execute', '--confirm', String((setPreview.preview as Row).confirmation), '--request-id', 'req-preserve-set'],
    0,
  );
  assert.equal((setExec.write as Row).outcome, 'verified');
  assert.equal(fx.users[1]!.use_fixedip, true);
  assert.equal(fx.users[1]!.fixed_ip, '192.168.10.60');
  assert.equal(fx.users[1]!.network_id, lanNetworkId);
  assert.deepEqual(stripReservationFields(fx.users[1]!), originalOtherFields, 'Set must leave every non-reservation field untouched');
  const setPut = fx.requests.filter(req => req.method === 'PUT').at(-1)!;
  assert.deepEqual(JSON.parse(setPut.body), {
    _id: secondUserId,
    use_fixedip: true,
    fixed_ip: '192.168.10.60',
    network_id: lanNetworkId,
  });

  // 2. Change reservation to a new IP on the IoT network.
  const changeFile = fx.writeBodyFile('change.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '10.20.0.60',
    network_id: iotNetworkId,
  });
  const changePreview = await fx.runCli(['client', 'reservation', 'set', '--body-file', changeFile], 0);
  const changeExec = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', changeFile, '--execute', '--confirm', String((changePreview.preview as Row).confirmation), '--request-id', 'req-preserve-change'],
    0,
  );
  assert.equal((changeExec.write as Row).outcome, 'verified');
  assert.equal(fx.users[1]!.fixed_ip, '10.20.0.60');
  assert.equal(fx.users[1]!.network_id, iotNetworkId);
  assert.deepEqual(stripReservationFields(fx.users[1]!), originalOtherFields, 'Change must leave every non-reservation field untouched');

  // 3. Remove (clear) the reservation: sends only _id and use_fixedip: false.
  const clearPreview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02'], 0);
  assert.deepEqual((clearPreview.preview as Row).body, {
    _id: secondUserId,
    use_fixedip: false,
  });
  const clearExec = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02', '--execute', '--confirm', String((clearPreview.preview as Row).confirmation), '--request-id', 'req-preserve-clear'],
    0,
  );
  assert.equal((clearExec.write as Row).outcome, 'verified');
  assert.equal(fx.users[1]!.use_fixedip, false);
  const clearPut = fx.requests.filter(req => req.method === 'PUT').at(-1)!;
  assert.deepEqual(JSON.parse(clearPut.body), {
    _id: secondUserId,
    use_fixedip: false,
  });
  assert.deepEqual(stripReservationFields(fx.users[1]!), originalOtherFields, 'Clear must leave every non-reservation field untouched');

  // 4. Attempting to pass non-reservation fields in set body is refused before writing.
  const extraFieldFile = fx.writeBodyFile('extra.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.61',
    network_id: lanNetworkId,
    name: 'Should Not Be Allowed',
  });
  const extraRefused = await fx.runCli(['client', 'reservation', 'set', '--body-file', extraFieldFile], 1);
  assert.equal((extraRefused.error as Row).code, 'INVALID_ARGUMENT');
  assert.equal(fx.getMutationCount(), 3);
});

test('refuses invalid IP, out-of-network IP, conflicting reservation, and unknown client without writing', async t => {
  const fx = await createController(t);
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      internalApi: { enabled: true },
    },
  });

  // 1. Invalid IPs.
  for (const badIp of ['not-an-ip', '192.168.10.999', '2001:db8::1', '0.0.0.0', '127.0.0.1', '224.0.0.1']) {
    const file = fx.writeBodyFile('bad-ip.json', {
      mac: 'aa:bb:cc:dd:ee:02',
      fixed_ip: badIp,
      network_id: lanNetworkId,
    });
    const refused = await fx.runCli(['client', 'reservation', 'set', '--body-file', file], 1);
    assert.equal((refused.error as Row).code, 'INVALID_ARGUMENT', badIp);
  }

  // 2. Address outside the client's network (and network/broadcast/gateway addresses, plus unknown network).
  for (const [label, fixedIp, networkId, expectedCode] of [
    ['outside subnet', '10.20.0.50', lanNetworkId, 'INVALID_ARGUMENT'],
    ['network address', '192.168.10.0', lanNetworkId, 'INVALID_ARGUMENT'],
    ['broadcast address', '192.168.10.255', lanNetworkId, 'INVALID_ARGUMENT'],
    ['gateway address', '192.168.10.1', lanNetworkId, 'INVALID_ARGUMENT'],
    ['unknown network', '192.168.10.60', 'aaaaaaaaaaaaaaaaaaaaaaaa', 'NOT_FOUND'],
  ] as const) {
    const file = fx.writeBodyFile('bad-net.json', {
      mac: 'aa:bb:cc:dd:ee:02',
      fixed_ip: fixedIp,
      network_id: networkId,
    });
    const refused = await fx.runCli(['client', 'reservation', 'set', '--body-file', file], 1);
    assert.equal((refused.error as Row).code, expectedCode, label);
  }

  // 3. Address already reserved for another client (192.168.10.50 is reserved for aa:bb:cc:dd:ee:01).
  const conflictFile = fx.writeBodyFile('conflict.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.50',
    network_id: lanNetworkId,
  });
  const conflict = await fx.runCli(['client', 'reservation', 'set', '--body-file', conflictFile], 1);
  assert.equal((conflict.error as Row).code, 'RESERVATION_CONFLICT');
  assert.match(String((conflict.error as Row).message), /already reserved.*aa:bb:cc:dd:ee:01/);

  // 4. Unknown client on set and clear.
  const unknownSetFile = fx.writeBodyFile('unknown-client.json', {
    mac: 'aa:bb:cc:dd:ee:99',
    fixed_ip: '192.168.10.99',
    network_id: lanNetworkId,
  });
  const unknownSet = await fx.runCli(['client', 'reservation', 'set', '--body-file', unknownSetFile], 1);
  assert.equal((unknownSet.error as Row).code, 'NOT_FOUND');
  assert.match(String((unknownSet.error as Row).message), /Unknown client/);

  const unknownClearByMac = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:99'], 1);
  assert.equal((unknownClearByMac.error as Row).code, 'NOT_FOUND');

  const unknownClearById = await fx.runCli(['client', 'reservation', 'clear', '--user-id', '507f1f77bcf86cd799439099'], 1);
  assert.equal((unknownClearById.error as Row).code, 'NOT_FOUND');

  assert.equal(fx.getMutationCount(), 0, 'Every refusal must send zero mutations');
});

test('internal reservation write enforces allowWrites, grants, UNIFI_AXI_READ_ONLY, preview, confirm, journal, and read-back', async t => {
  const fx = await createController(t);
  const bodyFile = fx.writeBodyFile('update.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.60',
    network_id: lanNetworkId,
  });

  // 1. internalApi.allowWrites: false allows preview, denies execute.
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true, allowWrites: false } } });
  const preview = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0);
  assert.equal(preview.apiSurface, 'internal');
  assert.equal(preview.unofficial, true);
  const previewData = preview.preview as Row;
  assert.equal(previewData.outcome, 'preview');
  assert.equal(previewData.method, 'PUT');
  assert.equal(previewData.path, `/proxy/network/api/s/${siteRef}/rest/user/${secondUserId}`);
  const confirmation = String(previewData.confirmation);
  assert.match(confirmation, /^[a-f0-9]{64}$/);

  const deniedNoWrite = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirmation, '--request-id', 'req-denied-1'],
    1,
  );
  assert.equal((deniedNoWrite.error as Row).code, 'WRITE_DENIED');
  assert.equal(fx.getMutationCount(), 0);

  // 2. Enable allowWrites + exact grant, but UNIFI_AXI_READ_ONLY=1 still blocks.
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      internalApi: { enabled: true, allowWrites: true, operations: ['setClientReservation', 'clearClientReservation'] },
    },
  });
  const preview2 = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0);
  const confirmation2 = String((preview2.preview as Row).confirmation);

  const deniedReadOnly = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirmation2, '--request-id', 'req-ro-1'],
    1,
    { UNIFI_AXI_READ_ONLY: '1' },
  );
  assert.equal((deniedReadOnly.error as Row).code, 'WRITE_DENIED');
  assert.equal(fx.getMutationCount(), 0);

  // 3. Confirmation mismatch fails before mutation.
  const mismatch = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', '0'.repeat(64), '--request-id', 'req-bad-confirm'],
    1,
  );
  assert.equal((mismatch.error as Row).code, 'CONFIRMATION_MISMATCH');
  assert.equal(fx.getMutationCount(), 0);

  // 4. Execute with exact confirmation succeeds and verifies via read-back.
  const executed = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirmation2, '--request-id', 'req-set-1'],
    0,
  );
  assert.equal(executed.apiSurface, 'internal');
  assert.equal(executed.unofficial, true);
  assert.equal((executed.write as Row).outcome, 'verified');
  assert.equal((executed.write as Row).target, secondUserId);
  assert.equal(fx.getMutationCount(), 1);

  // 5. Re-running with the same request-id reconciles read-only without resending mutation.
  const replay = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirmation2, '--request-id', 'req-set-1'],
    0,
  );
  assert.equal((replay.write as Row).outcome, 'verified');
  assert.equal((replay.reconciliation as Row).readOnly, true);
  assert.equal(fx.getMutationCount(), 1);

  // 6. Replaying the same request-id with a modified body fails with WRITE_BINDING_MISMATCH.
  fx.writeBodyFile('update.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.61',
    network_id: lanNetworkId,
  });
  const changed = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirmation2, '--request-id', 'req-set-1'],
    1,
  );
  assert.equal((changed.error as Row).code, 'WRITE_BINDING_MISMATCH');
  assert.equal(fx.getMutationCount(), 1);

  // 7. write show and write reconcile work for internal write request IDs.
  const shown = await fx.runCli(['write', 'show', '--request-id', 'req-set-1'], 0);
  assert.equal(shown.apiSurface, 'internal');
  assert.equal(shown.unofficial, true);
  assert.equal((shown.write as Row).outcome, 'verified');

  const reconciled = await fx.runCli(['write', 'reconcile', '--request-id', 'req-set-1'], 0);
  assert.equal(reconciled.apiSurface, 'internal');
  assert.equal(reconciled.unofficial, true);
  assert.equal((reconciled.reconciliation as Row).outcome, 'verified');

  // 8. Clear an existing reservation and verify read-back; clearing again is a no-op with zero mutations.
  const clearPreview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02'], 0);
  const clearConfirm = String((clearPreview.preview as Row).confirmation);
  const cleared = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02', '--execute', '--confirm', clearConfirm, '--request-id', 'req-clear-1'],
    0,
  );
  assert.equal((cleared.write as Row).outcome, 'verified');
  assert.equal(fx.getMutationCount(), 2);

  const noopPreview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02'], 0);
  const noopConfirm = String((noopPreview.preview as Row).confirmation);
  const noop = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02', '--execute', '--confirm', noopConfirm, '--request-id', 'req-clear-noop'],
    0,
  );
  assert.equal((noop.write as Row).outcome, 'no-op');
  assert.equal(fx.getMutationCount(), 2, 'No-op clear must not send a mutation');
});

test('internal writes run without a write setting and follow an official writes restriction', async t => {
  for (const [label, settings, allowed] of [
    ['no setting', {}, true],
    ['official writes off', { writes: { allowWrites: false } }, false],
    ['official list without the grant', { writes: { operations: ['createNetwork'] } }, false],
    ['official list with the grant', { writes: { operations: ['setClientReservation'] } }, true],
    ['internal setting wins over official writes off', { writes: { allowWrites: false }, internalApi: { enabled: true, allowWrites: true } }, true],
    ['internal list', { internalApi: { enabled: true, operations: ['clearClientReservation'] } }, false],
    ['empty internal list', { internalApi: { enabled: true, allowWrites: true, operations: [] } }, false],
  ] as const) {
    const fx = await createController(t);
    fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true }, ...settings } });
    const bodyFile = fx.writeBodyFile('set.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: lanNetworkId });
    const preview = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0);
    const confirm = String((preview.preview as Row).confirmation);
    const result = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirm,
      '--request-id', `req-default-${label.replaceAll(' ', '-')}`], allowed ? 0 : 1);
    assert.equal(fx.getMutationCount(), allowed ? 1 : 0, label);
    if (!allowed) assert.equal((result.error as Row).code, 'WRITE_DENIED', label);
  }
});

test('hosted internal writes without a setting stay refused before any mutation', async t => {
  const hosted = { UNIFI_AXI_HOSTED: '1' };
  for (const internalApi of [{ enabled: true }, { enabled: true, allowWrites: true }]) {
    const fx = await createController(t);
    fx.writeConfig({ lab: { ...fx.baseProfile, internalApi } });
    const bodyFile = fx.writeBodyFile('set.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: lanNetworkId });
    const preview = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0, hosted);
    const confirm = String((preview.preview as Row).confirmation);
    const denied = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirm,
      '--request-id', 'req-hosted-default'], 1, hosted);
    assert.equal((denied.error as Row).code, 'WRITE_DENIED');
    assert.equal(fx.getMutationCount(), 0);
  }
});

test('hosted execution sends a granted INT-003 reservation set', async t => {
  const hosted = { UNIFI_AXI_HOSTED: '1' };
  const fx = await createController(t);
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true, allowWrites: true, operations: ['setClientReservation'] } } });
  const bodyFile = fx.writeBodyFile('set.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: lanNetworkId });
  const preview = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0, hosted);
  const confirm = String((preview.preview as Row).confirmation);
  const result = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirm,
    '--request-id', 'req-hosted-set'], 0, hosted);
  assert.equal((result.write as Row).operation, 'INT-003');
  assert.equal((result.write as Row).outcome, 'verified');
  assert.equal(fx.getMutationCount(), 1);
});

test('hosted execution sends granted internal writes and passes on the controller refusal', async t => {
  const hosted = { UNIFI_AXI_HOSTED: '1' };
  for (const status of [undefined, 403]) {
    const fx = await createController(t, status === undefined ? {} : { failMutationStatus: status });
    fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true, allowWrites: true, operations: ['clearClientReservation'] } } });
    const preview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01'], 0, hosted);
    const confirm = String((preview.preview as Row).confirmation);
    const args = ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01', '--execute', '--confirm', confirm, '--request-id', `req-hosted-${status ?? 'ok'}`];
    const result = await fx.runCli(args, status === undefined ? 0 : 1, hosted);
    assert.equal(fx.getMutationCount(), 1);
    if (status === undefined) {
      assert.equal((result.write as Row).outcome, 'verified');
    } else {
      assert.equal((result.write as Row).outcome, 'rejected');
      assert.equal((result.error as Row).code, 'WRITE_REJECTED');
      assert.equal((result.upstream as Row).status, 403);
    }
  }
});

test('internal mutation never retries on 5xx and keeps accepted when read-back mismatches', async t => {
  // 1. 503 mutation is never retried and records outcome: unknown.
  const fx503 = await createController(t, { failMutationStatus: 503 });
  fx503.writeConfig({
    lab: {
      ...fx503.baseProfile,
      internalApi: { enabled: true, allowWrites: true, operations: ['setClientReservation'] },
    },
  });
  const bodyFile = fx503.writeBodyFile('set.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.70',
    network_id: lanNetworkId,
  });
  const preview = await fx503.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0);
  const confirm = String((preview.preview as Row).confirmation);
  const failed = await fx503.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirm, '--request-id', 'req-503'],
    1,
  );
  assert.equal((failed.write as Row).outcome, 'unknown');
  assert.equal((failed.error as Row).code, 'OUTCOME_UNKNOWN');
  assert.equal(fx503.getMutationCount(), 1, 'Mutations must never be retried');

  // 2. Read-back mismatch keeps outcome: accepted (not verified).
  const fxMismatch = await createController(t, { readBackOverrideIp: '192.168.10.250' });
  fxMismatch.writeConfig({
    lab: {
      ...fxMismatch.baseProfile,
      internalApi: { enabled: true, allowWrites: true, operations: ['setClientReservation'] },
    },
  });
  const bodyFile2 = fxMismatch.writeBodyFile('set2.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.71',
    network_id: lanNetworkId,
  });
  const preview2 = await fxMismatch.runCli(['client', 'reservation', 'set', '--body-file', bodyFile2], 0);
  const confirm2 = String((preview2.preview as Row).confirmation);
  const accepted = await fxMismatch.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile2, '--execute', '--confirm', confirm2, '--request-id', 'req-mismatch'],
    0,
  );
  assert.equal((accepted.write as Row).outcome, 'accepted');
});

test('regression #91-1: refuses both configured dhcpd_gateway and ip_subnet interface address', async t => {
  const gwNetId = '65a1b2c3d4e5f60718293a60';
  const fx = await createController(t, {
    initialNetworks: [
      {
        _id: gwNetId,
        name: 'CustomGW',
        purpose: 'corporate',
        ip_subnet: '192.168.60.1/24',
        dhcpd_enabled: true,
        dhcpd_gateway_enabled: true,
        dhcpd_gateway: '192.168.60.254',
      },
    ],
  });
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true } } });

  for (const [label, ip, pattern] of [
    ['configured dhcpd_gateway', '192.168.60.254', /configured DHCP gateway/],
    ['ip_subnet interface address', '192.168.60.1', /gateway interface address/],
  ] as const) {
    const file = fx.writeBodyFile(`gw-${ip}.json`, { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: ip, network_id: gwNetId });
    const refused = await fx.runCli(['client', 'reservation', 'set', '--body-file', file], 1);
    assert.equal((refused.error as Row).code, 'INVALID_ARGUMENT', label);
    assert.match(String((refused.error as Row).message), pattern, label);
  }
  assert.equal(fx.getMutationCount(), 0);
});

test('regression #91-2: refuses non-DHCP networks, missing/unknown DHCP flags, and 0.0.0.0/0 while allowing clear', async t => {
  const wanId = '65a1b2c3d4e5f60718293a71';
  const vlanOnlyId = '65a1b2c3d4e5f60718293a72';
  const dhcpOffId = '65a1b2c3d4e5f60718293a73';
  const missingDhcpId = '65a1b2c3d4e5f60718293a74';
  const missingPurposeId = '65a1b2c3d4e5f60718293a75';
  const zeroSubnetId = '65a1b2c3d4e5f60718293a76';

  const fx = await createController(t, {
    initialUsers: [
      {
        _id: existingUserId,
        mac: 'aa:bb:cc:dd:ee:01',
        name: 'LegacyClient',
        use_fixedip: true,
        fixed_ip: '192.168.20.50',
        network_id: dhcpOffId,
      },
      {
        _id: secondUserId,
        mac: 'aa:bb:cc:dd:ee:02',
        name: 'Laptop',
        use_fixedip: false,
      },
    ],
    initialNetworks: [
      { _id: wanId, name: 'WAN', purpose: 'wan', ip_subnet: '203.0.113.1/24', dhcpd_enabled: true },
      { _id: vlanOnlyId, name: 'VLANOnly', purpose: 'vlan-only', ip_subnet: '192.168.30.1/24', dhcpd_enabled: true },
      { _id: dhcpOffId, name: 'NoDHCP', purpose: 'corporate', ip_subnet: '192.168.20.1/24', dhcpd_enabled: false },
      { _id: missingDhcpId, name: 'UnknownDHCP', purpose: 'corporate', ip_subnet: '192.168.40.1/24' },
      { _id: missingPurposeId, name: 'UnknownPurpose', ip_subnet: '192.168.50.1/24', dhcpd_enabled: true },
      { _id: zeroSubnetId, name: 'ZeroSubnet', purpose: 'corporate', ip_subnet: '0.0.0.0/0', dhcpd_enabled: true },
    ],
  });
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true } } });

  for (const [label, netId, ip, pattern] of [
    ['purpose wan', wanId, '203.0.113.50', /purpose/],
    ['purpose vlan-only', vlanOnlyId, '192.168.30.50', /purpose/],
    ['dhcpd_enabled false', dhcpOffId, '192.168.20.60', /dhcpd_enabled/],
    ['dhcpd_enabled missing', missingDhcpId, '192.168.40.60', /dhcpd_enabled/],
    ['purpose missing', missingPurposeId, '192.168.50.60', /purpose/],
    ['0.0.0.0/0 subnet', zeroSubnetId, '10.0.0.5', /unusable DHCP subnet/],
  ] as const) {
    const file = fx.writeBodyFile(`net-${netId}.json`, { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: ip, network_id: netId });
    const refused = await fx.runCli(['client', 'reservation', 'set', '--body-file', file], 1);
    assert.equal((refused.error as Row).code, 'INVALID_ARGUMENT', label);
    assert.match(String((refused.error as Row).message), pattern, label);
  }
  assert.equal(fx.getMutationCount(), 0);

  // Removing an existing reservation on a DHCP-disabled network must still succeed.
  const clearPreview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01'], 0);
  const clearExec = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01', '--execute', '--confirm', String((clearPreview.preview as Row).confirmation), '--request-id', 'req-clear-dhcp-off'],
    0,
  );
  assert.equal((clearExec.write as Row).outcome, 'verified');
  assert.equal(fx.getMutationCount(), 1);
});

test('regression #91-3: replaying a completed request-id reconciles read-only even after another client takes the IP', async t => {
  const fx = await createController(t);
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true } } });

  const bodyFile = fx.writeBodyFile('replay-conflict.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.60',
    network_id: lanNetworkId,
  });
  const preview = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0);
  const confirm = String((preview.preview as Row).confirmation);
  const executed = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirm, '--request-id', 'req-replay-later-conflict'],
    0,
  );
  assert.equal((executed.write as Row).outcome, 'verified');
  assert.equal(fx.getMutationCount(), 1);

  // Simulate another client later taking 192.168.10.60 while Laptop moved away.
  fx.users[0]!.fixed_ip = '192.168.10.60';
  fx.users[1]!.use_fixedip = false;

  const replay = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', confirm, '--request-id', 'req-replay-later-conflict'],
    0,
  );
  assert.equal((replay.reconciliation as Row).readOnly, true);
  assert.equal(fx.getMutationCount(), 1, 'Replay must reconcile read-only and send zero PUTs');
});

test('regression #91-5: null optional fields on unrelated records do not fail reads or writes, while null on target network still refuses', async t => {
  const thirdUserId = '507f1f77bcf86cd799439033';
  const nullTargetNetId = '65a1b2c3d4e5f60718293a88';
  const fx = await createController(t, {
    initialUsers: [
      {
        _id: existingUserId,
        mac: 'aa:bb:cc:dd:ee:01',
        name: 'NAS',
        use_fixedip: true,
        fixed_ip: '192.168.10.50',
        network_id: lanNetworkId,
      },
      {
        _id: secondUserId,
        mac: 'aa:bb:cc:dd:ee:02',
        name: 'Laptop',
        use_fixedip: false,
      },
      {
        _id: thirdUserId,
        mac: 'aa:bb:cc:dd:ee:03',
        site_id: null,
        name: null,
        hostname: null,
        note: null,
        use_fixedip: null,
        fixed_ip: null,
        network_id: null,
        local_dns_record_enabled: null,
        local_dns_record: null,
        blocked: null,
      },
    ],
    initialNetworks: [
      {
        _id: lanNetworkId,
        name: 'LAN',
        purpose: 'corporate',
        ip_subnet: '192.168.10.1/24',
        dhcpd_enabled: true,
        dhcpd_gateway_enabled: null,
        dhcpd_gateway: null,
      },
      {
        _id: nullTargetNetId,
        name: null,
        purpose: 'corporate',
        ip_subnet: null,
        dhcpd_enabled: null,
        dhcpd_gateway_enabled: null,
        dhcpd_gateway: null,
      },
    ],
  });
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true } } });

  const listed = await fx.runCli(['client', 'reservation', 'list', '--all'], 0);
  assert.equal(listed.count, 3);

  // Write to valid LAN succeeds despite null fields on unrelated client & unrelated network.
  const okFile = fx.writeBodyFile('null-ok.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: lanNetworkId });
  const preview = await fx.runCli(['client', 'reservation', 'set', '--body-file', okFile], 0);
  assert.equal((preview.preview as Row).outcome, 'preview');

  // Write to target network with null dhcpd_enabled / ip_subnet still refuses.
  const badNetFile = fx.writeBodyFile('null-bad-net.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.61', network_id: nullTargetNetId });
  const refused = await fx.runCli(['client', 'reservation', 'set', '--body-file', badNetFile], 1);
  assert.equal((refused.error as Row).code, 'INVALID_ARGUMENT');
  assert.equal(fx.getMutationCount(), 0);
});

test('regression #91-6: preserves controller meta.msg on error responses after secret redaction', async t => {
  // 1. Write 400 error with meta.msg containing API key.
  const fxWrite = await createController(t, {
    failMutationStatus: 400,
    failMutationBody: { meta: { rc: 'error', msg: `api.err.FixedIpAlreadyUsed ${syntheticApiKey}` }, data: [] },
  });
  fxWrite.writeConfig({ lab: { ...fxWrite.baseProfile, internalApi: { enabled: true } } });
  const bodyFile = fxWrite.writeBodyFile('meta-msg.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: lanNetworkId });
  const preview = await fxWrite.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0);
  const rejected = await fxWrite.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile, '--execute', '--confirm', String((preview.preview as Row).confirmation), '--request-id', 'req-meta-msg'],
    1,
  );
  assert.equal((rejected.error as Row).code, 'WRITE_REJECTED');
  assert.equal((rejected.upstream as Row).status, 400);
  assert.equal((rejected.upstream as Row).message, 'api.err.FixedIpAlreadyUsed [REDACTED]');

  // 2. Read 403 error with meta.msg containing API key.
  const fxRead = await createController(t, {
    failReadStatus: 403,
    failReadBody: { meta: { rc: 'error', msg: `api.err.NoPermission ${syntheticApiKey}` }, data: [] },
  });
  fxRead.writeConfig({ lab: { ...fxRead.baseProfile, internalApi: { enabled: true } } });
  const readErr = await fxRead.runCli(['client', 'reservation', 'list'], 1);
  assert.equal((readErr.error as Row).code, 'UPSTREAM_ERROR');
  assert.equal((readErr.upstream as Row).message, 'api.err.NoPermission [REDACTED]');
});

test('regression #91-8: refuses unsafe site internalReference values that could escape /api/s/', async t => {
  for (const badSiteRef of ['.', '..', '../integration', 'default/../../integration']) {
    const fx = await createController(t, { siteRef: badSiteRef });
    fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true } } });
    const refused = await fx.runCli(['client', 'reservation', 'list'], 1);
    assert.equal((refused.error as Row).code, 'RESPONSE_INVALID', badSiteRef);
    assert.equal(
      fx.requests.some(req => req.path.startsWith('/proxy/network/api/')),
      false,
      `Unsafe site reference ${badSiteRef} must never call /proxy/network/api/`,
    );
  }
});

test('regression #91-r2-1: redacts API key across truncation boundary, JWT, and PEM in HTTP 200 meta.msg before truncating', async t => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.signatureToken123';
  const pem = '-----BEGIN PRIVATE KEY-----MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK-----END PRIVATE KEY-----';

  for (const [label, msg, forbidden] of [
    ['185-char prefix + API key across 200-char boundary', `${'x'.repeat(185)}${syntheticApiKey}`, syntheticApiKey.slice(0, 15)],
    ['JWT in meta.msg', `api.err.Invalid ${jwt}`, jwt],
    ['PEM in meta.msg', `api.err.Invalid ${pem}`, 'MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBK'],
  ] as const) {
    const fx = await createController(t, {
      rawUsersPayload: { meta: { rc: 'error', msg }, data: [] },
    });
    fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true } } });
    const res = await fx.runCli(['client', 'reservation', 'list'], 1);
    assert.equal((res.error as Row).code, 'RESPONSE_INVALID', label);
    const message = String((res.error as Row).message);
    assert.equal(message.includes(forbidden), false, `${label}: leaked secret fragment in "${message}"`);
    assert.match(message, /\[REDACTED\]/, label);
  }
});

test('regression #91-r2-2: replayed clear with wrong --mac fails with WRITE_BINDING_MISMATCH even after client returns 404', async t => {
  const fx = await createController(t);
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true } } });

  const preview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01'], 0);
  const confirm = String((preview.preview as Row).confirmation);
  const cleared = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01', '--execute', '--confirm', confirm, '--request-id', 'req-clear-404-replay'],
    0,
  );
  assert.equal((cleared.write as Row).outcome, 'verified');
  assert.equal(fx.getMutationCount(), 1);

  // Remove the client so GET /rest/user/{id} returns 404.
  fx.users.splice(0, 1);

  const wrongMacReplay = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:99', '--execute', '--confirm', confirm, '--request-id', 'req-clear-404-replay'],
    1,
  );
  assert.equal((wrongMacReplay.error as Row).code, 'WRITE_BINDING_MISMATCH');
  assert.equal(fx.getMutationCount(), 1, 'Wrong-MAC replay must not send a PUT');

  const rightMacReplay = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01', '--execute', '--confirm', confirm, '--request-id', 'req-clear-404-replay'],
    0,
  );
  assert.equal((rightMacReplay.reconciliation as Row).readOnly, true);
  assert.equal(fx.getMutationCount(), 1);
});
