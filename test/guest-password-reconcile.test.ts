import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const site = '9361553d-e20d-45b8-a516-6948ab010011';
const guestId = '9c850c83-2222-4222-8222-000000000001';
const oldSecret = 'SYNTHETIC-GUEST-PW-STALE-OLD-111';
const newSecret = 'SYNTHETIC-GUEST-PW-FRESH-NEW-222';
const secretKey = 'password';
const envKey = 'UNIFI_AXI_TEST_RECONCILE_KEY';
const syntheticApiKey = 'synthetic-api-key-for-reconcile-test';

type Row = Record<string, unknown>;

let temporary: string;
let key: Buffer;
let cert: string;
let fingerprint: string;
let writesMod: typeof import('../dist/writes.js');
let profilesMod: typeof import('../dist/profiles.js');
let securityMod: typeof import('../dist/security.js');
let catalogueMod: typeof import('../dist/catalogue.js');

function collectFiles(directory: string): string[] {
  if (!existsSync(directory)) return [];
  return readdirSync(directory).flatMap(entry => {
    const full = join(directory, entry);
    return statSync(full).isDirectory() ? collectFiles(full) : [full];
  });
}

function makeGuest(personalWifiPassword?: Row): Row {
  return {
    id: guestId,
    macAddress: 'ba:42:8b:0d:f4:01',
    authorization: {
      authorizedAt: '2026-12-14T10:00:00Z',
      expiresAt: '2026-12-15T10:00:00Z',
      authorizationMethod: 'VOUCHER',
      usage: { bytes: 1536, durationSec: 120, rxBytes: 1024, txBytes: 512 },
    },
    guestDetails: { roomNumber: '101', firstName: 'Synthetic', lastName: 'Guest' },
    ...(personalWifiPassword ? { personalWifiPassword } : {}),
  };
}

before(async () => {
  const build = spawnSync('pnpm', ['build'], { cwd: root, encoding: 'utf8', timeout: 60_000 });
  assert.ifError(build.error);
  assert.equal(build.status, 0, `${build.stdout}\n${build.stderr}`);

  temporary = mkdtempSync(join(tmpdir(), 'unifi-guest-reconcile-'));
  chmodSync(temporary, 0o700);
  const result = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
    '-keyout', 'server.key', '-out', 'server.crt', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost'], { cwd: temporary, encoding: 'utf8' });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stderr);
  key = readFileSync(join(temporary, 'server.key'));
  cert = readFileSync(join(temporary, 'server.crt'), 'utf8');
  fingerprint = new X509Certificate(cert).fingerprint256.replaceAll(':', '').toLowerCase();

  writesMod = await import('../dist/writes.js');
  profilesMod = await import('../dist/profiles.js');
  securityMod = await import('../dist/security.js');
  catalogueMod = await import('../dist/catalogue.js');
});

after(() => {
  if (temporary) rmSync(temporary, { recursive: true, force: true });
});

async function setupFixture(t: test.TestContext, options: {
  initialPersonal?: Row;
  postResponse: () => Row;
}) {
  let currentPersonal = options.initialPersonal;
  let postCount = 0;
  const collection = `/proxy/network/integration/v1/sites/${site}/hotspot/guests`;

  const server = createServer({ key, cert }, (request, response) => {
    const url = new URL(request.url!, 'https://localhost');
    response.setHeader('content-type', 'application/json');
    if (url.pathname.endsWith('/info')) {
      response.end(JSON.stringify({ applicationVersion: '11.1.61' }));
      return;
    }
    if (request.method === 'GET' && url.pathname === collection) {
      const guest = makeGuest(currentPersonal);
      response.end(JSON.stringify({ offset: 0, limit: 25, count: 1, totalCount: 1, data: [guest] }));
      return;
    }
    if (request.method === 'GET' && url.pathname === `${collection}/${guestId}`) {
      response.end(JSON.stringify(makeGuest(currentPersonal)));
      return;
    }
    if (request.method === 'POST' && url.pathname === `${collection}/${guestId}/personal-wifi-password`) {
      postCount++;
      response.statusCode = 201;
      response.end(JSON.stringify(options.postResponse()));
      return;
    }
    response.statusCode = 404;
    response.end('{}');
  });

  t.after(async () => {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const port = (server.address() as AddressInfo).port;

  const caseDir = mkdtempSync(join(temporary, 'case-'));
  chmodSync(caseDir, 0o700);
  const configDir = join(caseDir, 'config');
  const journalDir = join(caseDir, 'journal');
  mkdirSync(configDir, { mode: 0o700 });
  if (process.platform !== 'win32') mkdirSync(journalDir, { mode: 0o700 });

  const previousLog = process.env.UNIFI_AXI_WRITE_LOG;
  const previousKey = process.env[envKey];
  process.env.UNIFI_AXI_WRITE_LOG = journalDir;
  process.env[envKey] = syntheticApiKey;
  t.after(() => {
    if (previousLog === undefined) delete process.env.UNIFI_AXI_WRITE_LOG;
    else process.env.UNIFI_AXI_WRITE_LOG = previousLog;
    if (previousKey === undefined) delete process.env[envKey];
    else process.env[envKey] = previousKey;
  });

  const configFile = join(configDir, 'config.json');
  writeFileSync(configFile, JSON.stringify({
    version: 1,
    defaultProfile: 'lab',
    profiles: {
      lab: {
        origin: `https://localhost:${port}`,
        siteId: site,
        apiKey: { env: envKey },
        tls: {
          trustedCertificatePem: cert,
          peerFingerprintSha256: fingerprint,
          connectAddress: '127.0.0.1',
        },
        writes: {
          allowWrites: true,
          operations: ['issuePersonalWifiPassword'],
        },
      },
    },
  }), { mode: 0o600 });
  const { PrivateFiles } = await import('../dist/private-file.js');
  const profiles = new profilesMod.Profiles(configFile, process.platform === 'win32'
    ? new PrivateFiles('win32', (path, action) => {
      assert.equal(path, configFile);
      assert.equal(action, 'verify');
    }) : undefined);

  const redactor = new securityMod.Redactor();
  return {
    profiles,
    redactor,
    async assertWindowsRefusal(execution: Promise<unknown>, requestId: string) {
      await assert.rejects(execution, { code: 'WRITE_UNSUPPORTED' });
      await assert.rejects(writesMod.inspectWrite(profiles, 'lab', redactor, requestId, true), { code: 'WRITE_NOT_FOUND' });
      assert.equal(postCount, 0);
      assert.equal(existsSync(journalDir), false);
    },
    journalDir,
    setPersonal: (next: Row | undefined) => { currentPersonal = next; },
    postCount: () => postCount,
  };
}

test('write reconcile retains accepted when guest read-back retains stale personal Wi-Fi credential and verifies once updated', async (t) => {
  const fixture = await setupFixture(t, {
    initialPersonal: { chosenByGuest: false, ssid: 'Hotel Guests', [secretKey]: oldSecret },
    postResponse: () => ({ chosenByGuest: false, ssid: 'Hotel Guests', [secretKey]: newSecret }),
  });
  const op = catalogueMod.catalogue.find(item => item.id === 'OP-078')!;
  const { redactor } = fixture;

  const preview = await writesMod.writeOperation(fixture.profiles, 'lab', redactor, op, { 'guest-id': guestId }, false) as {
    preview: { confirmation: string };
  };
  const requestId = 'stale-readback-reconcile';
  const execution = writesMod.writeOperation(fixture.profiles, 'lab', redactor, op, {
    'guest-id': guestId,
    confirm: preview.preview.confirmation,
    'request-id': requestId,
  }, true);
  if (process.platform === 'win32') return fixture.assertWindowsRefusal(execution, requestId);
  const executed = await execution as { write: { outcome: string } };

  assert.equal(executed.write.outcome, 'accepted', 'Initial execute stays accepted while read-back retains old credential');
  assert.equal(fixture.postCount(), 1);

  const journalFiles = collectFiles(fixture.journalDir);
  assert.ok(journalFiles.length > 0, 'WriteJournal persisted intent');
  for (const file of journalFiles) {
    const content = readFileSync(file, 'utf8');
    assert.equal(content.includes(oldSecret), false, `Journal ${file} must not store old credential`);
    assert.equal(content.includes(newSecret), false, `Journal ${file} must not store new credential`);
  }

  // Reconcile while read-back STILL contains the stale/previous credential must retain accepted.
  const staleReconcile = await writesMod.inspectWrite(fixture.profiles, 'lab', redactor, requestId, true) as {
    write: { outcome: string };
    reconciliation: { outcome: string; readOnly: boolean };
  };
  assert.equal(staleReconcile.write.outcome, 'accepted');
  assert.equal(staleReconcile.reconciliation.outcome, 'accepted');
  assert.equal(fixture.postCount(), 1, 'Reconcile never resends POST');

  // Reconcile with mismatched SSID must also retain accepted.
  fixture.setPersonal({ chosenByGuest: false, ssid: 'Other SSID', [secretKey]: newSecret });
  const wrongSsidReconcile = await writesMod.inspectWrite(fixture.profiles, 'lab', redactor, requestId, true) as {
    write: { outcome: string };
    reconciliation: { outcome: string; readOnly: boolean };
  };
  assert.equal(wrongSsidReconcile.write.outcome, 'accepted');
  assert.equal(wrongSsidReconcile.reconciliation.outcome, 'accepted');

  // Once read-back reflects the exact acknowledged ssid and credential, reconcile upgrades to verified.
  fixture.setPersonal({ chosenByGuest: false, ssid: 'Hotel Guests', [secretKey]: newSecret });
  const freshReconcile = await writesMod.inspectWrite(fixture.profiles, 'lab', redactor, requestId, true) as {
    write: { outcome: string };
    reconciliation: { outcome: string; readOnly: boolean };
  };
  assert.equal(freshReconcile.write.outcome, 'verified');
  assert.equal(freshReconcile.reconciliation.outcome, 'verified');
  assert.equal(fixture.postCount(), 1);
});

test('write reconcile retains accepted when OP-078 acknowledgement omitted credential so no durable digest exists', async (t) => {
  const fixture = await setupFixture(t, {
    initialPersonal: { chosenByGuest: false, ssid: 'Hotel Guests', [secretKey]: oldSecret },
    postResponse: () => ({ chosenByGuest: false, ssid: 'Hotel Guests' }),
  });
  const op = catalogueMod.catalogue.find(item => item.id === 'OP-078')!;
  const { redactor } = fixture;

  const preview = await writesMod.writeOperation(fixture.profiles, 'lab', redactor, op, { 'guest-id': guestId }, false) as {
    preview: { confirmation: string };
  };
  const requestId = 'no-digest-reconcile';
  const execution = writesMod.writeOperation(fixture.profiles, 'lab', redactor, op, {
    'guest-id': guestId,
    confirm: preview.preview.confirmation,
    'request-id': requestId,
  }, true);
  if (process.platform === 'win32') return fixture.assertWindowsRefusal(execution, requestId);
  const executed = await execution as { write: { outcome: string } };
  assert.equal(executed.write.outcome, 'accepted');

  const reconciled = await writesMod.inspectWrite(fixture.profiles, 'lab', redactor, requestId, true) as {
    write: { outcome: string };
    reconciliation: { outcome: string; readOnly: boolean };
  };
  assert.equal(reconciled.write.outcome, 'accepted');
  assert.equal(reconciled.reconciliation.outcome, 'accepted');
});
