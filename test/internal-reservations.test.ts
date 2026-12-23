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
const createdUserId = '507f1f77bcf86cd799439033';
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
  initialUsers?: Row[];
  badResponse?: boolean;
  failMutationStatus?: number;
  readBackOverrideIp?: string;
}

async function createController(t: test.TestContext, options: FixtureOptions = {}) {
  const version = options.version ?? '11.1.61';
  const users: Row[] = (options.initialUsers ?? [
    {
      _id: existingUserId,
      mac: 'aa:bb:cc:dd:ee:01',
      site_id: '507f1f77bcf86cd799439000',
      name: 'NAS',
      use_fixedip: true,
      fixed_ip: '192.168.10.50',
      network_id: '65a1b2c3d4e5f60718293a4b',
    },
    {
      _id: secondUserId,
      mac: 'aa:bb:cc:dd:ee:02',
      site_id: '507f1f77bcf86cd799439000',
      name: 'Laptop',
      use_fixedip: false,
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
          data: [{ id: siteUuid, internalReference: siteRef, name: 'Default' }],
        }));
        return;
      }

      const internalBase = `/proxy/network/api/s/${siteRef}/rest/user`;
      if (url.pathname === internalBase && request.method === 'GET') {
        if (options.badResponse) {
          response.end(JSON.stringify({ meta: { rc: 'error' }, data: [] }));
          return;
        }
        response.end(JSON.stringify({ meta: { rc: 'ok' }, data: users }));
        return;
      }
      if (url.pathname.startsWith(`${internalBase}/`) && request.method === 'GET') {
        const id = url.pathname.slice(`${internalBase}/`.length).toLowerCase();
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
      if (url.pathname === internalBase && request.method === 'POST') {
        mutationCount++;
        if (options.failMutationStatus) {
          response.statusCode = options.failMutationStatus;
          response.end(JSON.stringify({ message: `Injected failure ${syntheticApiKey}` }));
          return;
        }
        const payload = JSON.parse(bodyText) as Row;
        const created: Row = { _id: createdUserId, site_id: '507f1f77bcf86cd799439000', ...payload };
        users.push(created);
        response.end(JSON.stringify({ meta: { rc: 'ok' }, data: [created] }));
        return;
      }
      if (url.pathname.startsWith(`${internalBase}/`) && request.method === 'PUT') {
        mutationCount++;
        if (options.failMutationStatus) {
          response.statusCode = options.failMutationStatus;
          response.end(JSON.stringify({ message: `Injected failure ${syntheticApiKey}` }));
          return;
        }
        const id = url.pathname.slice(`${internalBase}/`.length).toLowerCase();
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

test('official-only mode refuses internal commands before any network call and discovery labels them', async t => {
  const fx = await createController(t);
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      writes: { allowWrites: true, operations: ['setClientReservation', 'clearClientReservation'] },
    },
  });

  // Discovery labels every official and internal operation with its effect.
  const discovery = await fx.runCli(['commands'], 0);
  assert.equal(discovery.count, 83);
  const rows = discovery.commands as Row[];
  assert.equal(rows.filter(entry => entry.apiSurface === 'official').length, 79);
  assert.deepEqual(rows.filter(entry => entry.apiSurface === 'internal').map(({ id, command, effect, versions }) => [id, command, effect, versions]), [
    ['INT-001', 'client reservation list', 'read', ['11.1.61']],
    ['INT-002', 'client reservation show', 'read', ['11.1.61']],
    ['INT-003', 'client reservation set', 'write', ['11.1.61']],
    ['INT-004', 'client reservation clear', 'write', ['11.1.61']],
  ]);

  // Official info works normally.
  const info = await fx.runCli(['info'], 0);
  assert.equal((info.information as Row).applicationVersion, '11.1.61');
  assert.equal(fx.requests.length, 1);

  // Internal commands refuse with INTERNAL_API_DISABLED and send zero HTTP requests.
  const beforeCount = fx.requests.length;
  const bodyFile = fx.writeBodyFile('set.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.60',
    network_id: '65a1b2c3d4e5f60718293a4b',
  });
  for (const args of [
    ['client', 'reservation', 'list'],
    ['client', 'reservation', 'show', '--mac', 'aa:bb:cc:dd:ee:01'],
    ['client', 'reservation', 'set', '--body-file', bodyFile],
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01'],
  ]) {
    const refused = await fx.runCli(args, 1);
    assert.equal(refused.apiSurface, 'internal');
    assert.equal((refused.error as Row).code, 'INTERNAL_API_DISABLED');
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
      network_id: '65a1b2c3d4e5f60718293a4b',
    });

    for (const args of [
      ['client', 'reservation', 'list'],
      ['client', 'reservation', 'show', '--mac', 'aa:bb:cc:dd:ee:01'],
      ['client', 'reservation', 'set', '--body-file', bodyFile],
      ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:01'],
    ]) {
      const refused = await fx.runCli(args, 1);
      assert.equal(refused.apiSurface, 'internal');
      assert.equal((refused.error as Row).code, 'UNVERIFIED_API_VERSION', `${args.join(' ')} on ${version}`);
    }
    assert.equal(
      fx.requests.some(req => req.path.startsWith('/proxy/network/api/')),
      false,
      `Unverified version ${version} must never call /proxy/network/api/`,
    );
  }
});

test('internal reservation reads (list and show) validate pinned schemas and filter correctly', async t => {
  const fx = await createController(t);
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      internalApi: { enabled: true },
    },
  });

  const listed = await fx.runCli(['client', 'reservation', 'list'], 0);
  assert.equal(listed.apiSurface, 'internal');
  assert.equal(listed.siteReference, siteRef);
  assert.equal(listed.count, 1);
  assert.equal(((listed.reservations as Row[])[0]!).mac, 'aa:bb:cc:dd:ee:01');
  assert.equal(((listed.reservations as Row[])[0]!).fixed_ip, '192.168.10.50');

  const listedAll = await fx.runCli(['client', 'reservation', 'list', '--all'], 0);
  assert.equal(listedAll.count, 2);

  const shownByMac = await fx.runCli(['client', 'reservation', 'show', '--mac', 'AA:BB:CC:DD:EE:01'], 0);
  assert.equal(shownByMac.apiSurface, 'internal');
  assert.equal((shownByMac.reservation as Row).id, existingUserId);

  const shownById = await fx.runCli(['client', 'reservation', 'show', '--user-id', existingUserId], 0);
  assert.equal((shownById.reservation as Row).fixed_ip, '192.168.10.50');

  const missing = await fx.runCli(['client', 'reservation', 'show', '--mac', 'ff:ff:ff:ff:ff:ff'], 1);
  assert.equal((missing.error as Row).code, 'NOT_FOUND');

  // Invalid controller schema fails closed.
  const badFx = await createController(t, { badResponse: true });
  badFx.writeConfig({ lab: { ...badFx.baseProfile, internalApi: { enabled: true } } });
  const invalid = await badFx.runCli(['client', 'reservation', 'list'], 1);
  assert.equal((invalid.error as Row).code, 'RESPONSE_INVALID');
});

test('internal reservation write enforces allowWrites, grants, UNIFI_AXI_READ_ONLY, preview, confirm, journal, and read-back', async t => {
  const fx = await createController(t);
  const bodyFile = fx.writeBodyFile('update.json', {
    mac: 'aa:bb:cc:dd:ee:02',
    fixed_ip: '192.168.10.60',
    network_id: '65a1b2c3d4e5f60718293a4b',
    name: 'Work Laptop',
    note: 'Reserved via internal adapter',
  });

  // 1. internalApi.allowWrites: false allows preview, denies execute.
  fx.writeConfig({ lab: { ...fx.baseProfile, internalApi: { enabled: true, allowWrites: false } } });
  const preview = await fx.runCli(['client', 'reservation', 'set', '--body-file', bodyFile], 0);
  assert.equal(preview.apiSurface, 'internal');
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

  // 6. write show and write reconcile work for internal write request IDs.
  const shown = await fx.runCli(['write', 'show', '--request-id', 'req-set-1'], 0);
  assert.equal(shown.apiSurface, 'internal');
  assert.equal((shown.write as Row).outcome, 'verified');

  const reconciled = await fx.runCli(['write', 'reconcile', '--request-id', 'req-set-1'], 0);
  assert.equal(reconciled.apiSurface, 'internal');
  assert.equal((reconciled.reconciliation as Row).outcome, 'verified');

  // 7. Create a brand new user reservation via POST and verify read-back.
  const createFile = fx.writeBodyFile('create.json', {
    mac: 'aa:bb:cc:dd:ee:99',
    fixed_ip: '192.168.10.99',
    network_id: '65a1b2c3d4e5f60718293a4b',
    name: 'Printer',
  });
  const createPreview = await fx.runCli(['client', 'reservation', 'set', '--body-file', createFile], 0);
  assert.equal((createPreview.preview as Row).method, 'POST');
  assert.equal((createPreview.preview as Row).path, `/proxy/network/api/s/${siteRef}/rest/user`);
  const createConfirm = String((createPreview.preview as Row).confirmation);
  const created = await fx.runCli(
    ['client', 'reservation', 'set', '--body-file', createFile, '--execute', '--confirm', createConfirm, '--request-id', 'req-create-1'],
    0,
  );
  assert.equal((created.write as Row).outcome, 'verified');
  assert.equal((created.write as Row).target, createdUserId);
  assert.equal(fx.getMutationCount(), 2);

  // 8. Clear an existing reservation and verify read-back; clearing again is a no-op with zero mutations.
  const clearPreview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02'], 0);
  const clearConfirm = String((clearPreview.preview as Row).confirmation);
  const cleared = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02', '--execute', '--confirm', clearConfirm, '--request-id', 'req-clear-1'],
    0,
  );
  assert.equal((cleared.write as Row).outcome, 'verified');
  assert.equal(fx.getMutationCount(), 3);

  const noopPreview = await fx.runCli(['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02'], 0);
  const noopConfirm = String((noopPreview.preview as Row).confirmation);
  const noop = await fx.runCli(
    ['client', 'reservation', 'clear', '--mac', 'aa:bb:cc:dd:ee:02', '--execute', '--confirm', noopConfirm, '--request-id', 'req-clear-noop'],
    0,
  );
  assert.equal((noop.write as Row).outcome, 'no-op');
  assert.equal(fx.getMutationCount(), 3, 'No-op clear must not send a mutation');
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
    const bodyFile = fx.writeBodyFile('set.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: '65a1b2c3d4e5f60718293a4b' });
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
    const bodyFile = fx.writeBodyFile('set.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: '65a1b2c3d4e5f60718293a4b' });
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
  const bodyFile = fx.writeBodyFile('set.json', { mac: 'aa:bb:cc:dd:ee:02', fixed_ip: '192.168.10.60', network_id: '65a1b2c3d4e5f60718293a4b' });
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
    network_id: '65a1b2c3d4e5f60718293a4b',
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
    network_id: '65a1b2c3d4e5f60718293a4b',
  });
  const preview2 = await fxMismatch.runCli(['client', 'reservation', 'set', '--body-file', bodyFile2], 0);
  const confirm2 = String((preview2.preview as Row).confirmation);
  const accepted = await fxMismatch.runCli(
    ['client', 'reservation', 'set', '--body-file', bodyFile2, '--execute', '--confirm', confirm2, '--request-id', 'req-mismatch'],
    0,
  );
  assert.equal((accepted.write as Row).outcome, 'accepted');
});

test('created reservation replay', async t => {
  const fx = await createController(t);
  fx.writeConfig({
    lab: {
      ...fx.baseProfile,
      internalApi: { enabled: true, allowWrites: true, operations: ['setClientReservation'] },
    },
  });
  const body = {
    mac: 'aa:bb:cc:dd:ee:99',
    fixed_ip: '192.168.10.99',
    network_id: '65a1b2c3d4e5f60718293a4b',
  };
  const args = ['client', 'reservation', 'set', '--body-file', fx.writeBodyFile('create.json', body)];
  const preview = await fx.runCli(args);
  assert.equal((preview.preview as Row).method, 'POST');
  const execute = [...args, '--execute', '--confirm', String((preview.preview as Row).confirmation), '--request-id', 'req-replay'];
  const created = await fx.runCli(execute);
  assert.equal((created.write as Row).outcome, 'verified');
  const replay = await fx.runCli(execute);
  assert.equal((replay.write as Row).target, createdUserId);
  assert.equal((replay.write as Row).auditId, (created.write as Row).auditId);
  assert.equal((replay.reconciliation as Row).readOnly, true);
  assert.equal((replay.reconciliation as Row).outcome, 'verified');

  fx.writeBodyFile('create.json', { ...body, fixed_ip: '192.168.10.100' });
  const changed = await fx.runCli(execute, 1);
  assert.equal((changed.error as Row).code, 'WRITE_BINDING_MISMATCH');
  assert.equal(fx.getMutationCount(), 1);
});
