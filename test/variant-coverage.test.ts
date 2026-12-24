import assert from 'node:assert/strict';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { VariantCoverage, obligations, type Exchange } from './variant-coverage.ts';
import { protocolVariants } from './protocol-variants.ts';
import { firewallBody, firewallRecord, id, site } from './policy-fixtures.ts';
import contractVersions from '../src/contract-versions.json' with { type: 'json' };

const { contractValidator } = await import(new URL('../dist/validation.js', import.meta.url).href) as typeof import('../src/validation.js');

const root = fileURLToPath(new URL('../', import.meta.url));
const base = `/proxy/network/integration/v1/sites/${site}/firewall/policies`;
const scope = { ipVersion: 'IPV4_AND_IPV6', protocolFilter: { type: 'NAMED_PROTOCOL', matchOpposite: false, protocol: { name: 'DCCP' } } };

for (const version of Object.keys(contractVersions)) {
  test(`generated protocol fixtures satisfy the detail contract on ${version}`, () => {
    const validator = contractValidator(version);
    const pointer = '#/paths/~1v1~1sites~1{siteId}~1firewall~1policies~1{firewallPolicyId}/get/responses/200/content/application~1json/schema';
    for (const { ipVersion, name } of protocolVariants(version)) {
      const body = { ...firewallBody(version), ipProtocolScope: { ipVersion,
        protocolFilter: { type: 'NAMED_PROTOCOL', matchOpposite: false, protocol: { name } } } };
      assert.deepEqual(validator.validate(pointer, firewallRecord(version, body)), [], `${ipVersion}/${name}`);
    }
  });

  test(`DCCP is observed in every firewall operation position on ${version}`, () => {
    const coverage = new VariantCoverage('synthetic-test-key', root);
    const previews = new Map();
    const info: Exchange = { method: 'GET', path: '/proxy/network/integration/v1/info', request: '',
      response: JSON.stringify({ applicationVersion: version }), status: 200 };
    const body = { ...firewallBody(version), ipProtocolScope: scope };
    const emitted = { ...body, ipProtocolScope: { ...scope, protocolFilter: { ...scope.protocolFilter, protocol: { name: 'dccp' } } } };
    const record = firewallRecord(version, body);
    coverage.observe(['firewall', 'policy', 'list'], { firewallPolicies: [record], offset: 0, count: 1, totalCount: 1, complete: true },
      [info, { method: 'GET', path: `${base}?offset=0&limit=25`, request: '',
        response: JSON.stringify({ data: [record], offset: 0, limit: 25, count: 1, totalCount: 1 }), status: 200 }], previews);
    coverage.observe(['firewall', 'policy', 'show'], { firewallPolicy: record },
      [info, { method: 'GET', path: `${base}/${id}`, request: '', response: JSON.stringify(record), status: 200 }], previews);
    coverage.observe(['firewall', 'policy', 'create'], { preview: { body: emitted } }, [info], previews);
    coverage.observe(['firewall', 'policy', 'create', '--execute'], { write: { operation: 'OP-031', outcome: 'verified', target: id } },
      [info, { method: 'POST', path: base, request: JSON.stringify(emitted), response: JSON.stringify(record), status: 201 }], previews);
    coverage.observe(['firewall', 'policy', 'update'], { preview: { body: emitted } }, [info], previews);
    coverage.observe(['firewall', 'policy', 'update', '--execute'], { write: { operation: 'OP-037', outcome: 'verified', target: id } },
      [info, { method: 'PUT', path: `${base}/${id}`, request: JSON.stringify(emitted), response: JSON.stringify(record), status: 200 }], previews);
    coverage.observe(['firewall', 'policy', 'patch', '--execute'], { write: { operation: 'OP-036', outcome: 'verified', target: id } },
      [info, { method: 'PATCH', path: `${base}/${id}`, request: JSON.stringify({ loggingEnabled: true }), response: JSON.stringify(record), status: 200 }], previews);
    assert.equal(coverage.rows().filter(row => row.case === 'VAR-054' && row.version === version && row.status === 'passed').length, 7);
  });

  test(`protocol scenarios include the ledger DCCP selection on ${version}`, () => {
    assert.ok(protocolVariants(version).some(variant => variant.ipVersion === 'IPV4_AND_IPV6' && variant.name === 'DCCP'));
  });
}

for (const [name, wireScope, publishedScope] of [
  ['wrong enclosing IP scope', { ...scope, ipVersion: 'IPV4' }, { ...scope, ipVersion: 'IPV4' }],
  ['public output drops DCCP', scope, { ipVersion: 'IPV4_AND_IPV6' }],
] as const) {
  test(`${name} cannot satisfy VAR-054`, () => {
    const coverage = new VariantCoverage('synthetic-test-key', root);
    const previews = new Map();
    const wire = firewallRecord('10.6.109', { ...firewallBody('10.6.109'), ipProtocolScope: wireScope });
    const published = { ...wire, ipProtocolScope: publishedScope };
    coverage.observe(['firewall', 'policy', 'show'], { firewallPolicy: published }, [
      { method: 'GET', path: '/proxy/network/integration/v1/info', request: '', response: '{"applicationVersion":"10.6.109"}', status: 200 },
      { method: 'GET', path: `${base}/${id}`, request: '', response: JSON.stringify(wire), status: 200 },
    ], previews);
    assert.equal(coverage.rows().find(row => row.case === 'VAR-054' && row.version === '10.6.109' && row.operation === 'OP-035')?.status, 'pending-obligation');
  });
}

test('operation success requires a matching executed write exchange', () => {
  const coverage = new VariantCoverage('synthetic-test-key', root);
  const previews = new Map();
  const info: Exchange = { method: 'GET', path: '/proxy/network/integration/v1/info', request: '',
    response: '{"applicationVersion":"10.6.109"}', status: 200 };
  const body = firewallBody('10.6.109');
  coverage.observe(['firewall', 'policy', 'create'], { preview: { body } }, [info], previews);
  assert.equal(coverage.operationRows('10.6.109').find(row => row.operation === 'OP-031')?.status, 'not-observed');
  const executed = { write: { operation: 'OP-031', outcome: 'verified', target: id } };
  coverage.observe(['firewall', 'policy', 'create', '--execute'], executed, [info], previews);
  assert.equal(coverage.operationRows('10.6.109').find(row => row.operation === 'OP-031')?.status, 'not-observed');
  coverage.observe(['firewall', 'policy', 'create', '--execute'], executed,
    [info, { method: 'POST', path: base, request: JSON.stringify(body),
      response: JSON.stringify(firewallRecord('10.6.109', body)), status: 201 }], previews);
  assert.equal(coverage.operationRows('10.6.109').find(row => row.operation === 'OP-031')?.status, 'passed');
});

test('a prior single page cannot mask an incorrect multi-page completion flag', () => {
  const version = '10.6.109';
  const coverage = new VariantCoverage('synthetic-test-key', root);
  const args = ['firewall', 'policy', 'list'];
  const records = [firewallRecord(version), { ...firewallRecord(version), id: '8c850c83-1111-4111-8111-000000000002' }];
  const info: Exchange = { method: 'GET', path: '/proxy/network/integration/v1/info', request: '',
    response: JSON.stringify({ applicationVersion: version }), status: 200 };
  const page = (offset: number, totalCount: number): Exchange => ({ method: 'GET', path: `${base}?offset=${offset}&limit=1`,
    request: '', response: JSON.stringify({ offset, limit: 1, count: 1, totalCount, data: [records[offset]] }), status: 200 });
  coverage.observe(args, { firewallPolicies: [records[0]], offset: 0, count: 1, totalCount: 1, complete: true },
    [info, page(0, 1)], new Map());
  const exchanges = [info, page(0, 2), page(1, 2)];
  const result = { firewallPolicies: records, offset: 0, count: 2, totalCount: 2, complete: true };
  coverage.observe(args, result, exchanges, new Map());
  assert.throws(() => coverage.observe(args, { ...result, complete: false }, exchanges, new Map()), { code: 'ERR_ASSERTION' });
});

for (const [operation, command, path, key, record] of [
  ['OP-044', 'hotspot voucher list', 'hotspot/vouchers', 'vouchers', { id, code: '4861409510', name: 'Synthetic voucher' }],
  ['OP-069', 'wifi broadcast list', 'wifi/broadcasts', 'wifiBroadcasts', { id, name: 'Synthetic Wi-Fi' }],
] as const) {
  test(`${command} omits public records only for a matching secret-output receipt`, () => {
    const coverage = new VariantCoverage('synthetic-test-key', root);
    const page = { offset: 0, limit: 25, count: 1, totalCount: 1, data: [record] };
    const destination = '/synthetic/secrets.json';
    const metadata = { ids: [id], offset: 0, count: 1, totalCount: 1, complete: true };
    const receipt = { operation, path: destination, delivered: true };
    const exchanges: Exchange[] = [
      { method: 'GET', path: '/proxy/network/integration/v1/info', request: '', response: '{"applicationVersion":"10.6.109"}', status: 200 },
      { method: 'GET', path: `/proxy/network/integration/v1/sites/${site}/${path}?offset=0&limit=25`,
        request: '', response: JSON.stringify(page), status: 200 },
    ];
    const args = command.split(' ');
    coverage.observe([...args, '--secret-output', destination], { ...metadata, receipt }, exchanges, new Map());
    assert.deepEqual(coverage.rows().filter(row => row.operation === operation && row.version === '10.6.109' && row.status === 'passed'), []);
    assert.throws(() => coverage.observe(args, { ...metadata, [key]: {} }, exchanges, new Map()), /must publish a records array/);
    assert.throws(() => coverage.observe(args, { ...metadata, receipt }, exchanges, new Map()), /must publish a records array/);
    assert.throws(() => coverage.observe([...args, '--secret-output', destination],
      { ...metadata, receipt: { ...receipt, operation: 'OP-001' } }, exchanges, new Map()), /must publish a records array/);
  });
}

test('every unobserved ledger position carries a pending reason', () => {
  const rows = new VariantCoverage('synthetic-test-key', root).rows();
  const expected = obligations.cases.reduce((count, variant) => count + variant.versions.length * variant.positions.length, 0);
  assert.equal(rows.length, expected);
  assert.equal(new Set(rows.map(row => row.case)).size, 1251);
  assert.equal(rows.filter(row => row.status === 'pending-obligation' && row.reason).length, expected);
});

test('the secrets switch changes only vendor secrets in the expected output', () => {
  const coverage = new VariantCoverage('synthetic-test-key', root);
  const row = { id, name: 'Synthetic voucher', code: 'VOUCHER-CANARY', authorizedGuestCount: 0, createdAt: '2026-10-30T12:00:00Z',
    expired: false, timeLimitMinutes: 60, token: 'OTHER-TOKEN', apiKey: 'OTHER-KEY', echo: 'synthetic-test-key',
    extra: { passphrase: 'PASS-CANARY', password: 'WORD-CANARY' } };
  const exchanges: Exchange[] = [
    { method: 'GET', path: '/proxy/network/integration/v1/info', request: '', response: JSON.stringify({ applicationVersion: '10.6.109' }), status: 200 },
    { method: 'GET', path: `/proxy/network/integration/v1/sites/${site}/hotspot/vouchers?offset=0&limit=25`, request: '',
      response: JSON.stringify({ offset: 0, limit: 25, count: 1, totalCount: 1, data: [row] }), status: 200 }];
  const observe = (voucher: Record<string, unknown>, showSecrets: boolean) => coverage.observe(['hotspot', 'voucher', 'list'],
    { vouchers: [voucher], offset: 0, count: 1, totalCount: 1, complete: true }, exchanges, new Map(), showSecrets);
  const hidden = '[REDACTED]';
  const shown = { ...row, token: hidden, apiKey: hidden, echo: hidden };
  const closed = { ...shown, code: hidden, extra: { passphrase: hidden, password: hidden } };
  observe(closed, false);
  observe(shown, true);
  for (const [voucher, showSecrets] of [[shown, false], [closed, true], [{ ...shown, token: row.token }, true], [{ ...shown, apiKey: row.apiKey }, true],
    [{ ...closed, extra: { ...closed.extra, password: row.extra.password } }, false], [{ ...shown, echo: row.echo }, true]] as const) {
    assert.throws(() => observe(voucher, showSecrets), { code: 'ERR_ASSERTION' });
  }
});
