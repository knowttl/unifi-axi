import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Harness } from './writes.ts';
import contractVersions from '../src/contract-versions.json' with { type: 'json' };

type Row = Record<string, unknown>;

const site = '9361553d-e20d-45b8-a516-6948ab010011';
const ids = [1, 2, 3, 4, 5].map(n => `9c850c83-2222-4222-8222-${String(n).padStart(12, '0')}`);
const guestId = ids[0]!;
const secondId = ids[1]!;
const lateId = ids[2]!;
const neighbourId = ids[4]!;
const initialSecret = 'SYNTHETIC-GUEST-PW-INITIAL-111';
const issuedSecret = 'SYNTHETIC-GUEST-PW-ISSUED-222';
const rotatedSecret = 'SYNTHETIC-GUEST-PW-ROTATED-333';
const staleSecret = 'SYNTHETIC-GUEST-PW-STALE-RECONCILE-444';
const secretKey = 'password';

function makeGuest(id: string, overrides: Row = {}): Row {
  return {
    id,
    macAddress: `ba:42:8b:0d:f4:${id.slice(-2)}`,
    authorization: {
      authorizedAt: '2026-12-14T10:00:00Z',
      expiresAt: '2026-12-15T10:00:00Z',
      authorizationMethod: 'VOUCHER',
      usage: { bytes: 1536, durationSec: 120, rxBytes: 1024, txBytes: 512 },
    },
    guestDetails: { roomNumber: '101', firstName: 'Synthetic', lastName: 'Guest' },
    ...overrides,
  };
}

function collectFiles(directory: string): string[] {
  if (!existsSync(directory)) return [];
  return readdirSync(directory).flatMap(entry => {
    const full = join(directory, entry);
    return statSync(full).isDirectory() ? collectFiles(full) : [full];
  });
}

export async function verifyHotspotGuests(h: Harness) {
  const rows: Row[] = [];
  const guard = fileURLToPath(new URL('./fixtures/write-guard.ts', import.meta.url));
  const journalDir = join(h.home, 'hotspot-guest-journal');
  const env = { NODE_OPTIONS: `--import=${guard}`, UNIFI_AXI_TEST_PORT: String(h.port), UNIFI_AXI_WRITE_LOG: journalDir };
  const run = (args: string[], code = 0, overrides: Record<string, string> = {}) => h.cli(args, code, { ...env, ...overrides });
  const execute = (args: string[], confirmation: string, requestId: string) => [...args, '--execute', '--confirm', confirmation, '--request-id', requestId];
  const collection = `/proxy/network/integration/v1/sites/${site}/hotspot/guests`;
  const profile = {
    ...h.trusted,
    siteId: site,
    allowSecretExport: true,
    writes: {
      allowWrites: true,
      operations: ['unauthorizeGuests', 'unauthorizeGuest', 'issuePersonalWifiPassword', 'revokePersonalWifiPassword'],
    },
  };
  h.configure({ lab: profile });

  // 1. Per-version gating: older shipped contracts refuse all 6 operations cleanly before operation transport.
  for (const version of Object.keys(contractVersions).filter(v => v !== '11.1.61')) {
    h.seed(request => {
      const url = new URL(request.url!, h.trusted.origin);
      if (url.pathname.endsWith('/info')) return { applicationVersion: version };
      throw new Error(`Unexpected request on ${version}: ${request.method} ${url.pathname}`);
    });
    const gatedExport = join(h.home, `gated-${version}-secrets.json`);
    for (const [operation, args] of [
      ['OP-074', ['hotspot', 'guest', 'list']],
      ['OP-074', ['hotspot', 'guest', 'list', '--secret-output', gatedExport]],
      ['OP-075', ['hotspot', 'guest', 'show', '--guest-id', guestId]],
      ['OP-075', ['hotspot', 'guest', 'show', '--guest-id', guestId, '--secret-output', gatedExport]],
      ['OP-076', ['hotspot', 'guest', 'unauthorize-many', '--filter', "guestDetails.roomNumber.eq('101')"]],
      ['OP-077', ['hotspot', 'guest', 'unauthorize', '--guest-id', guestId]],
      ['OP-078', ['hotspot', 'guest', 'password', 'issue', '--guest-id', guestId]],
      ['OP-078', ['hotspot', 'guest', 'password', 'issue', '--guest-id', guestId, '--secret-output', gatedExport, '--execute', '--confirm', '0'.repeat(64), '--request-id', `gated-${version}`]],
      ['OP-079', ['hotspot', 'guest', 'password', 'revoke', '--guest-id', guestId]],
    ] as const) {
      const before = h.requests().length;
      const refused = await run([...args], 1);
      assert.equal(refused.error.code, 'UNSUPPORTED_API_VERSION', `${operation} on ${version}`);
      assert.equal(h.requests().length, before + 1, `${operation} on ${version} sends only /v1/info`);
      assert.equal(existsSync(gatedExport), false, 'Refused operation never creates --secret-output');
    }
    rows.push({ task: 'Stage-3', operation: ['OP-074', 'OP-075', 'OP-076', 'OP-077', 'OP-078', 'OP-079'],
      version, status: 'passed', direction: 'version-gated-before-transport' });
  }

  // 2. Full 11.1.61 offline coverage for all 6 operations.
  const version = '11.1.61';
  let state: Row[] = [
    makeGuest(guestId, { personalWifiPassword: { chosenByGuest: false, ssid: 'Hotel Guests', [secretKey]: initialSecret } }),
    makeGuest(secondId, { personalWifiPassword: { chosenByGuest: true, ssid: 'Hotel Guests' } }),
    makeGuest(neighbourId, { guestDetails: { roomNumber: '202' } }),
  ];
  const mutations: { method: string; path: string }[] = [];
  let nextSecret = issuedSecret;
  let badStatus = 0;
  let verificationFailure = false;
  let revokeAcknowledged = false;
  let injectLate = false;
  let deferIssuedState = false;
  let pendingIssued: Row | undefined;
  let usageTick = 0;

  h.seed(async (request, response) => {
    assert.equal(request.headers['x-api-key'], h.syntheticKey);
    const url = new URL(request.url!, h.trusted.origin);
    if (url.pathname.endsWith('/info')) return { applicationVersion: version };
    assert.ok(url.pathname === collection || url.pathname.startsWith(`${collection}/`), `Unexpected path: ${url.pathname}`);
    if (request.method === 'GET') {
      if (verificationFailure && revokeAcknowledged) { response.statusCode = 503; response.end('{}'); return; }
      const withUsage = (row: Row): Row => {
        const auth = row.authorization as Row;
        return { ...row, authorization: { ...auth, usage: { bytes: 1536 + usageTick, durationSec: 120 + usageTick, rxBytes: 1024 + usageTick, txBytes: 512 } } };
      };
      if (url.pathname !== collection) {
        const target = url.pathname.split('/').at(-1)!;
        const found = state.find(row => row.id === target);
        if (!found) { response.statusCode = 404; response.end('{}'); return; }
        return withUsage(found);
      }
      const filter = url.searchParams.get('filter');
      const roomMatch = /^guestDetails\.roomNumber\.eq\('([^']+)'\)$/.exec(filter ?? '');
      const filtered = roomMatch
        ? state.filter(row => (row.guestDetails as Row | undefined)?.roomNumber === roomMatch[1])
        : state;
      const offset = Number(url.searchParams.get('offset') ?? 0);
      const limit = Number(url.searchParams.get('limit') ?? 25);
      const data = filtered.slice(offset, offset + limit).map(withUsage);
      return { offset, limit, count: data.length, totalCount: filtered.length, data };
    }
    mutations.push({ method: request.method!, path: request.url! });
    if (badStatus) {
      response.statusCode = badStatus;
      response.end(badStatus === 409 ? JSON.stringify({ code: 'CONFLICT', message: 'Personal WiFi passwords disabled' }) : '{}');
      return;
    }
    if (request.method === 'POST' && url.pathname.endsWith('/personal-wifi-password')) {
      const target = url.pathname.split('/').at(-2)!;
      const issued = { chosenByGuest: false, ssid: 'Hotel Guests', [secretKey]: nextSecret };
      if (deferIssuedState) pendingIssued = issued;
      else state = state.map(row => row.id === target ? { ...row, personalWifiPassword: issued } : row);
      response.statusCode = 201;
      response.end(JSON.stringify(issued));
      return;
    }
    if (request.method === 'DELETE' && url.pathname.endsWith('/personal-wifi-password')) {
      const target = url.pathname.split('/').at(-2)!;
      state = state.map(row => {
        if (row.id !== target) return row;
        const copy = { ...row };
        delete copy.personalWifiPassword;
        return copy;
      });
      revokeAcknowledged = true;
      response.statusCode = 200;
      response.end();
      return;
    }
    if (request.method === 'DELETE' && url.pathname === collection) {
      if (injectLate) state.push(makeGuest(lateId));
      const match = /^and\(guestDetails\.roomNumber\.eq\('([^']+)'\),id\.in\(([^)]+)\)\)$/.exec(url.searchParams.get('filter')!);
      assert.ok(match, 'Bulk guest unauthorization conjoins original predicate with previewed UUIDs');
      const approved = match[2]!.split(',');
      const beforeCount = state.length;
      state = state.filter(row => (row.guestDetails as Row | undefined)?.roomNumber !== match[1] || !approved.includes(String(row.id).toLowerCase()));
      response.statusCode = 200;
      response.end(JSON.stringify({ unauthorizedGuestDeviceCount: beforeCount - state.length }));
      return;
    }
    if (request.method === 'DELETE') {
      const target = url.pathname.split('/').at(-1)!;
      const beforeCount = state.length;
      state = state.filter(row => row.id !== target);
      response.statusCode = 200;
      response.end(JSON.stringify({ unauthorizedGuestDeviceCount: beforeCount - state.length }));
      return;
    }
    throw new Error(`Unhandled request: ${request.method} ${url.pathname}`);
  });

  // 2a. Reads (OP-074, OP-075): redaction + --secret-output export
  const listed = await run(['hotspot', 'guest', 'list']) as unknown as { guests: { personalWifiPassword?: Record<string, unknown> }[] };
  assert.equal(listed.guests.length, 3);
  assert.equal(listed.guests[0]!.personalWifiPassword?.[secretKey], '[REDACTED]');
  assert.equal(JSON.stringify(listed).includes(initialSecret), false, 'List stdout never leaks personal Wi-Fi credential');
  const shown = await run(['hotspot', 'guest', 'show', '--guest-id', guestId]) as unknown as { guest: { personalWifiPassword?: Record<string, unknown> } };
  assert.equal(shown.guest.personalWifiPassword?.[secretKey], '[REDACTED]');
  assert.equal(JSON.stringify(shown).includes(initialSecret), false, 'Show stdout never leaks personal Wi-Fi credential');

  const listExport = join(h.home, 'guest-list-secrets.json');
  const showExport = join(h.home, 'guest-show-secrets.json');
  h.configure({ lab: { ...profile, allowSecretExport: false } });
  const beforeDenied = h.requests().length;
  assert.equal((await run(['hotspot', 'guest', 'list', '--secret-output', listExport], 1)).error.code, 'SECRET_EXPORT_DENIED');
  assert.equal(h.requests().length, beforeDenied);
  h.configure({ lab: profile });
  assert.equal((await run(['hotspot', 'guest', 'show', '--guest-id', guestId, '--secret-output', showExport], 1, { UNIFI_AXI_HOSTED: '1' })).error.code, 'HOSTED_DENIED');

  const listReceipt = await run(['hotspot', 'guest', 'list', '--secret-output', listExport]) as unknown as { receipt: { delivered: boolean } };
  assert.equal(listReceipt.receipt.delivered, true);
  assert.equal(JSON.stringify(listReceipt).includes(initialSecret), false);
  assert.deepEqual(JSON.parse(readFileSync(listExport, 'utf8')), {
    operation: 'OP-074',
    secrets: [{ id: guestId, path: `/personalWifiPassword/${secretKey}`, value: initialSecret }],
  });
  const showReceipt = await run(['hotspot', 'guest', 'show', '--guest-id', guestId, '--secret-output', showExport]) as unknown as { receipt: { delivered: boolean } };
  assert.equal(showReceipt.receipt.delivered, true);
  assert.equal(JSON.stringify(showReceipt).includes(initialSecret), false);
  assert.deepEqual(JSON.parse(readFileSync(showExport, 'utf8')), {
    operation: 'OP-075',
    secrets: [{ id: guestId, path: `/personalWifiPassword/${secretKey}`, value: initialSecret }],
  });
  rows.push({ task: 'Stage-3', operation: ['OP-074', 'OP-075'], version, status: 'passed', direction: 'read-redaction-and-secret-export' });

  if (process.platform === 'win32') {
    rows.push({ task: 'Stage-3', operation: ['OP-076', 'OP-077', 'OP-078', 'OP-079'], version, status: 'pending-native-windows' });
    return rows;
  }

  // 2b. OP-078 (issuePersonalWifiPassword): preview, usage-drift tolerance, --secret-output fault + recovery, plain execute, 409/500
  const issueExport = join(h.home, 'issued-guest-secret.json');
  const issueArgs = ['hotspot', 'guest', 'password', 'issue', '--guest-id', guestId, '--secret-output', issueExport];
  const issuePreview = await run(issueArgs) as unknown as { preview: { operation: string; grants: string[]; confirmation: string } };
  assert.equal(issuePreview.preview.operation, 'OP-078');
  assert.deepEqual(issuePreview.preview.grants, ['issuePersonalWifiPassword']);
  assert.equal(JSON.stringify(issuePreview).includes(initialSecret), false);
  // Usage counters changing between preview and execute must not invalidate confirmation.
  usageTick = 50;
  const beforeIssue = mutations.length;
  const issueRequestId = 'issue-guest-pw-fault';
  const issueFault = await run(execute(issueArgs, issuePreview.preview.confirmation, issueRequestId), 0,
    { UNIFI_AXI_TEST_FAULT: 'secret-disk', UNIFI_AXI_TEST_SECRET_DESTINATION: issueExport });
  assert.equal(issueFault.write.outcome, 'verified');
  assert.deepEqual(issueFault.delivery, { path: issueExport, delivered: false });
  assert.equal(existsSync(issueExport), false);
  assert.equal(JSON.stringify(issueFault).includes(issuedSecret), false);
  const issueRecovered = await run(execute(issueArgs, issuePreview.preview.confirmation, issueRequestId));
  assert.equal(issueRecovered.write.outcome, 'verified');
  assert.equal(issueRecovered.delivery?.delivered, true);
  assert.equal(JSON.stringify(issueRecovered).includes(issuedSecret), false);
  assert.deepEqual(JSON.parse(readFileSync(issueExport, 'utf8')), {
    operation: 'OP-078',
    secrets: [{ id: guestId, path: `/personalWifiPassword/${secretKey}`, value: issuedSecret }],
  });
  assert.equal(mutations.length, beforeIssue + 1, 'Delivery recovery reads guest without re-issuing credential');

  // Execute OP-078 without --secret-output (rotation) + 409 conflict
  nextSecret = rotatedSecret;
  const plainIssueArgs = ['hotspot', 'guest', 'password', 'issue', '--guest-id', guestId];
  const plainConfirmation = (await run(plainIssueArgs)).preview.confirmation;
  badStatus = 409;
  const conflictId = 'issue-guest-pw-409';
  const conflict = await run(execute(plainIssueArgs, plainConfirmation, conflictId), 1);
  assert.equal(conflict.write.outcome, 'rejected');
  assert.equal(conflict.error.code, 'WRITE_REJECTED');
  assert.equal(conflict.upstream?.status, 409);
  badStatus = 0;
  const rotated = await run(execute(plainIssueArgs, plainConfirmation, 'issue-guest-pw-rotate'));
  assert.equal(rotated.write.outcome, 'verified');
  assert.equal(JSON.stringify(rotated).includes(rotatedSecret), false);
  // Stale read-back during OP-078 execute + write reconcile retains accepted until read-back matches acknowledged credential.
  nextSecret = staleSecret;
  const staleConf = (await run(plainIssueArgs)).preview.confirmation;
  deferIssuedState = true;
  pendingIssued = undefined;
  const beforeStale = mutations.length;
  const staleId = 'issue-guest-pw-stale-reconcile';
  const staleResult = await run(execute(plainIssueArgs, staleConf, staleId));
  assert.equal(staleResult.write.outcome, 'accepted');
  const staleReconciled = await run(['write', 'reconcile', '--request-id', staleId]);
  assert.equal(staleReconciled.write.outcome, 'accepted');
  deferIssuedState = false;
  state = state.map(row => row.id === guestId ? { ...row, personalWifiPassword: pendingIssued! } : row);
  const freshReconciled = await run(['write', 'reconcile', '--request-id', staleId]);
  assert.equal(freshReconciled.write.outcome, 'verified');
  assert.equal(mutations.length, beforeStale + 1, 'Stale reconcile never resends credential issuance');
  rows.push({ task: 'Stage-3', operation: 'OP-078', version, status: 'passed', direction: 'issue-secret-export-recovery-and-conflict' });

  // 2c. OP-079 (revokePersonalWifiPassword): bodyless 200 direct verify, no-op when absent, and verification-failure reconcile
  const revokeArgs = ['hotspot', 'guest', 'password', 'revoke', '--guest-id', guestId];
  const revokeConfirmation = (await run(revokeArgs)).preview.confirmation;
  const beforeRevoke = mutations.length;
  const revokedOk = await run(execute(revokeArgs, revokeConfirmation, 'revoke-guest-pw-ok'));
  assert.equal(revokedOk.write.outcome, 'verified');
  assert.equal(mutations.length, beforeRevoke + 1);
  // Guest still exists, only personalWifiPassword was removed; revoking again is a no-op.
  assert.ok(state.some(row => row.id === guestId));
  const noopRevokeConfirmation = (await run(revokeArgs)).preview.confirmation;
  const noopRevoke = await run(execute(revokeArgs, noopRevokeConfirmation, 'revoke-guest-pw-noop'));
  assert.equal(noopRevoke.write.outcome, 'no-op');
  assert.equal(mutations.length, beforeRevoke + 1, 'Revoking absent personal password is a no-op');
  // Re-issue and verify bodyless revoke with verification 503 failure -> accepted -> reconcile -> verified.
  const reissueConf = (await run(plainIssueArgs)).preview.confirmation;
  assert.equal((await run(execute(plainIssueArgs, reissueConf, 'issue-guest-pw-for-reconcile'))).write.outcome, 'verified');
  const revokePendingConf = (await run(revokeArgs)).preview.confirmation;
  verificationFailure = true;
  revokeAcknowledged = false;
  const beforePendingRevoke = mutations.length;
  const revokeId = 'revoke-guest-pw-reconcile';
  const revokedPending = await run(execute(revokeArgs, revokePendingConf, revokeId));
  assert.equal(revokedPending.write.outcome, 'accepted');
  assert.equal(mutations.length, beforePendingRevoke + 1);
  verificationFailure = false;
  const reconciledRevoke = await run(['write', 'reconcile', '--request-id', revokeId]);
  assert.equal(reconciledRevoke.write.outcome, 'verified');
  assert.equal(mutations.length, beforePendingRevoke + 1, 'Reconciliation never resends revoke');
  rows.push({ task: 'Stage-3', operation: 'OP-079', version, status: 'passed', direction: 'bodyless-revoke-reconcile-and-noop' });

  // 2d. OP-077 (unauthorizeGuest): preview, 403 rejection, execute, verify, no-op when absent
  const unauthArgs = ['hotspot', 'guest', 'unauthorize', '--guest-id', secondId];
  const unauthConfirmation = (await run(unauthArgs)).preview.confirmation;
  badStatus = 403;
  const unauthRejected = await run(execute(unauthArgs, unauthConfirmation, 'unauth-guest-403'), 1);
  assert.equal(unauthRejected.write.outcome, 'rejected');
  badStatus = 0;
  const unauthed = await run(execute(unauthArgs, unauthConfirmation, 'unauth-guest-ok'));
  assert.equal(unauthed.write.outcome, 'verified');
  assert.equal(state.some(row => row.id === secondId), false);
  const unauthNoopConf = (await run(unauthArgs)).preview.confirmation;
  const beforeNoop = mutations.length;
  assert.equal((await run(execute(unauthArgs, unauthNoopConf, 'unauth-guest-noop'))).write.outcome, 'no-op');
  assert.equal(mutations.length, beforeNoop);
  rows.push({ task: 'Stage-3', operation: 'OP-077', version, status: 'passed', direction: 'unauthorize-single-and-noop' });

  // 2e. OP-076 (unauthorizeGuests): filter validation, redacted preview, conjoined filter with late arrival, empty no-op
  assert.equal((await run(['hotspot', 'guest', 'unauthorize-many', '--filter', "guestDetails.roomNumber.eq('101')) or (id.ne('x')"], 1)).error.code, 'INVALID_ARGUMENT');
  const bulkArgs = ['hotspot', 'guest', 'unauthorize-many', '--filter', "guestDetails.roomNumber.eq('101')"];
  const bulkPreview = await run(bulkArgs) as unknown as { preview: { path: string; targets: string[]; confirmation: string } };
  assert.equal(bulkPreview.preview.path.endsWith('?filter=[REDACTED]'), true);
  assert.deepEqual(bulkPreview.preview.targets, [guestId]);
  injectLate = true;
  const bulkResult = await run(execute(bulkArgs, bulkPreview.preview.confirmation, 'unauth-many-ok'));
  injectLate = false;
  assert.equal(bulkResult.write.outcome, 'verified');
  assert.equal(state.some(row => row.id === guestId), false);
  assert.equal(state.some(row => row.id === lateId), true, 'Late-arriving guest is protected by conjoined id.in(...) filter');
  assert.equal(state.some(row => row.id === neighbourId), true, 'Untouched neighbour survives');
  // Empty filter match is a no-op.
  const emptyArgs = ['hotspot', 'guest', 'unauthorize-many', '--filter', "guestDetails.roomNumber.eq('999')"];
  const emptyConf = (await run(emptyArgs)).preview.confirmation;
  const beforeEmpty = mutations.length;
  assert.equal((await run(execute(emptyArgs, emptyConf, 'unauth-many-empty'))).write.outcome, 'no-op');
  assert.equal(mutations.length, beforeEmpty);
  rows.push({ task: 'Stage-3', operation: 'OP-076', version, status: 'passed', direction: 'bulk-unauthorize-conjoined-filter-and-noop' });

  // 3. Verify zero secret bytes were ever persisted in WriteJournal files.
  const journalFiles = collectFiles(journalDir);
  assert.ok(journalFiles.length > 0, 'WriteJournal recorded mutations');
  for (const file of journalFiles) {
    const content = readFileSync(file, 'utf8');
    for (const secret of [initialSecret, issuedSecret, rotatedSecret, staleSecret]) {
      assert.equal(content.includes(secret), false, `WriteJournal ${file} must never store personal Wi-Fi credential`);
    }
  }

  return rows;
}
