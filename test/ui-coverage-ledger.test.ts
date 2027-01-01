import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import commands from '../src/commands.json' with { type: 'json' };
import { catalogue } from '../dist/catalogue.js';
import { internalCatalogue, internalVersions } from '../dist/internal-catalogue.js';

interface LedgerEntry {
  id: string;
  area: string;
  setting: string;
  surface: 'official' | 'internal' | 'gap';
  command: string | null;
  operationId: string | null;
  status: string;
  priority: string;
  internalEndpoint?: string;
  notes?: string;
}

interface ScopeDecision {
  date: string;
  summary: string;
  supportedInternalVersions: string[];
  allowedInternalAreas: string[];
  allowedInternalOperations: string[];
}

interface CoverageLedger {
  schemaVersion: number;
  targetNetworkVersion: string;
  scopeDecision: ScopeDecision;
  areas: string[];
  entries: LedgerEntry[];
}

const REQUIRED_AREAS = [
  'clients-dhcp',
  'networks',
  'wifi',
  'firewall',
  'acl',
  'dns',
  'traffic-lists',
  'vouchers',
  'hotspot-guests',
  'switch-ports-profiles',
  'routing-port-forwards',
  'device-radio',
  'wan-vpn-radius',
  'site-security-system',
];

const ledger = JSON.parse(
  readFileSync(new URL('../docs/ui-coverage-ledger.json', import.meta.url), 'utf8'),
) as CoverageLedger;

test('UI coverage ledger schema and required Network 11.1 areas are complete', () => {
  assert.equal(ledger.schemaVersion, 1);
  assert.equal(ledger.targetNetworkVersion, '11.1.61');
  assert.equal(ledger.scopeDecision.date, '2026-12-31');
  assert.match(ledger.scopeDecision.summary, /ec6c0feb-99a0-4744-bfe6-7dab88ba7587.*"Add all fifteen"/);
  assert.ok(ledger.scopeDecision.summary.length > 0, 'Scope decision summary must be recorded');
  assert.deepEqual(ledger.scopeDecision.supportedInternalVersions, [...internalVersions], 'Pinned internal versions in ledger must match internalCatalogue');
  assert.deepEqual([...ledger.areas].sort(), [...REQUIRED_AREAS].sort(), 'Ledger must enumerate all 14 UniFi Network 11.1 UI setting areas');

  const ids = new Set<string>();
  const coveredAreas = new Set<string>();
  for (const entry of ledger.entries) {
    assert.match(entry.id, /^UI-\d{3}$/, `Invalid ledger ID: ${entry.id}`);
    assert.equal(ids.has(entry.id), false, `Duplicate ledger ID: ${entry.id}`);
    ids.add(entry.id);
    assert.ok(ledger.areas.includes(entry.area), `Unknown area in ${entry.id}: ${entry.area}`);
    coveredAreas.add(entry.area);
    assert.ok(typeof entry.setting === 'string' && entry.setting.length > 0, `Empty setting in ${entry.id}`);
    assert.ok(['official', 'internal', 'gap'].includes(entry.surface), `Invalid surface in ${entry.id}: ${entry.surface}`);
    assert.ok(['P0', 'P1', 'P2', 'P3'].includes(entry.priority), `Invalid priority in ${entry.id}: ${entry.priority}`);
    if (entry.surface === 'gap') {
      assert.equal(entry.command, null, `Gap entry ${entry.id} must have command: null`);
      assert.equal(entry.operationId, null, `Gap entry ${entry.id} must have operationId: null`);
      assert.ok(['planned', 'unmapped'].includes(entry.status), `Invalid gap status in ${entry.id}: ${entry.status}`);
    } else {
      assert.ok(typeof entry.command === 'string' && entry.command.length > 0, `Non-gap entry ${entry.id} must name a command`);
      assert.ok(typeof entry.operationId === 'string' && entry.operationId.length > 0, `Non-gap entry ${entry.id} must name an operationId`);
    }
  }
  assert.deepEqual([...coveredAreas].sort(), [...REQUIRED_AREAS].sort(), 'Every required UI area must have at least one ledger entry');
});

test('UI coverage ledger has zero drift against official Integration API commands', () => {
  const officialEntries = ledger.entries.filter(entry => entry.surface === 'official');
  const ledgerOfficialCommands = officialEntries.map(entry => entry.command!);
  assert.equal(new Set(ledgerOfficialCommands).size, ledgerOfficialCommands.length, 'Duplicate official command in UI coverage ledger');

  const expectedCommands = commands.map(entry => entry.command);
  assert.deepEqual(
    [...ledgerOfficialCommands].sort(),
    [...expectedCommands].sort(),
    'Undocumented drift: every command in src/commands.json must appear exactly once as surface=official in docs/ui-coverage-ledger.json',
  );

  for (const entry of officialEntries) {
    const op = catalogue.find(item => item.command === entry.command);
    assert.ok(op, `Official ledger command missing from catalogue: ${entry.command}`);
    assert.equal(entry.operationId, op.id, `Operation ID mismatch for ${entry.command}`);
    assert.equal(entry.status, op.status, `Status drift for official command ${entry.command}`);
  }
});

test('UI coverage ledger has zero drift against opt-in internal API commands', () => {
  const internalEntries = ledger.entries.filter(entry => entry.surface === 'internal');
  const ledgerInternalCommands = internalEntries.map(entry => entry.command!);
  assert.equal(new Set(ledgerInternalCommands).size, ledgerInternalCommands.length, 'Duplicate internal command in UI coverage ledger');

  const expectedInternalCommands = internalCatalogue.map(entry => entry.command);
  assert.deepEqual(
    [...ledgerInternalCommands].sort(),
    [...expectedInternalCommands].sort(),
    'Undocumented drift: every command in internalCatalogue must appear exactly once as surface=internal in docs/ui-coverage-ledger.json',
  );

  for (const entry of internalEntries) {
    const op = internalCatalogue.find(item => item.command === entry.command);
    assert.ok(op, `Internal ledger command missing from internalCatalogue: ${entry.command}`);
    assert.equal(entry.operationId, op.id, `Internal operation ID mismatch for ${entry.command}`);
    assert.equal(entry.status, op.status, `Status drift for internal command ${entry.command}`);
    assert.equal(entry.internalEndpoint, op.path, `Internal entry ${entry.id} must record its internal endpoint`);
    assert.ok(ledger.scopeDecision.allowedInternalAreas.includes(entry.area), `Internal entry ${entry.id} exceeds allowed scope decision area: ${entry.area}`);
    assert.ok(ledger.scopeDecision.allowedInternalOperations.includes(entry.operationId!), `Internal entry ${entry.id} exceeds allowed scope decision operations: ${entry.operationId}`);
  }
});

test('UI coverage ledger records all fifteen settings of the scope decision as built', () => {
  const byId = new Map(ledger.entries.map(entry => [entry.id, entry]));
  for (const id of ['UI-008', 'UI-015', 'UI-021', 'UI-073', 'UI-074', 'UI-075', 'UI-076', 'UI-077',
    'UI-086', 'UI-087', 'UI-092', 'UI-093', 'UI-094', 'UI-097', 'UI-098']) {
    assert.equal(byId.get(id)?.status, 'implemented', id);
    assert.equal(byId.get(id)?.surface, 'internal', id);
  }
});

test('the README command table names every opt-in internal command', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  const row = readme.split('\n').find(line => line.startsWith('| Unofficial, opt-in |'))!;
  const listed = [...row.matchAll(/`([^`]+)`/g)].flatMap(match => {
    const words = match[1]!.split(' ');
    return words.pop()!.split('/').map(action => [...words, action].join(' '));
  });
  assert.deepEqual(listed.sort(), internalCatalogue.map(entry => entry.command).sort());
});
