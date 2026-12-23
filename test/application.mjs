import assert from 'node:assert/strict';
import contractVersions from '../src/contract-versions.json' with { type: 'json' };

// Independent synthetic records, never derived from catalogue or application output.
const first = { id: '9361553d-e20d-45b8-a516-6948ab010011', internalReference: 'north', name: 'North lab' };
const second = { id: '5925a212-9b6e-402b-a675-c658ab010022', internalReference: 'south', name: 'South lab' };

const hintArguments = hint => hint.match(/(?:[^\s'\\]|'[^']*'|\\.)+/g)
  .map(word => word.replace(/'([^']*)'|\\(.)/g, (_, quoted, escaped) => quoted ?? escaped)).slice(1);

export async function verifyApplication({ cli, configure, trusted, config, seed, requests }) {
  let version = '10.6.109';
  let records = [first, second];
  const serve = request => {
    const url = new URL(request.url, trusted.origin);
    if (url.pathname === '/proxy/network/integration/v1/info') {
      return { applicationVersion: version, siteManagerVersion: '5.2.23' };
    }
    assert.equal(url.pathname, '/proxy/network/integration/v1/sites', 'Only application and site reads are allowed');
    const offset = Number(url.searchParams.get('offset'));
    const limit = Number(url.searchParams.get('limit'));
    const data = records.slice(offset, offset + Math.min(limit, 1));
    return { offset, limit, count: data.length, totalCount: records.length, data };
  };
  const profile = { ...trusted, siteId: first.id };
  configure({ lab: profile });
  for (version of Object.keys(contractVersions)) {
    for (const args of [['info'], ['doctor'], ['site', 'list'], []]) {
      seed(serve);
      const result = await cli(args);
      assert.equal(result.information.applicationVersion, version);
      assert.equal(result.information.siteManagerVersion, '5.2.23');
      assert.deepEqual(result.api, { applicationVersion: version, contract: version, status: 'verified', writesAvailable: process.platform !== 'win32' },
        'Writes are available without a write setting');
      if (args[0] === 'doctor') assert.deepEqual(result.doctor, { credentials: 'resolved', tls: 'verified', application: 'accessible' });
      if (args[0] === 'site' || args.length === 0) {
        assert.deepEqual(result.sites, records);
        assert.equal(result.count, 2);
        assert.equal(result.totalCount, 2);
        assert.equal(result.complete, true);
        assert.equal(result.selectedSite, first.id);
      } else assert.equal(requests().length, 1, 'Info and doctor read only application information');
    }
    for (const [label, operations, allowed] of [
      ['delete', ['deleteNetwork'], true],
      ['unmanaged create', ['createNetwork', 'createNetwork:UNMANAGED'], true],
      ['switch create', ['createNetwork', 'createNetwork:SWITCH'], true],
      ['gateway create', ['createNetwork', 'createNetwork:GATEWAY'], true],
      ['unmanaged update', ['updateNetwork', 'updateNetwork:UNMANAGED'], true],
      ['switch update', ['updateNetwork', 'updateNetwork:SWITCH'], true],
      ['gateway update', ['updateNetwork', 'updateNetwork:GATEWAY'], true],
      ['operation without variant', ['updateNetwork'], false],
      ['variant without operation', ['updateNetwork:GATEWAY'], false],
      ['mismatched operation and variant', ['createNetwork', 'updateNetwork:GATEWAY'], false],
    ]) {
      configure({ lab: { ...profile, writes: { allowWrites: true, operations } } });
      seed(serve);
      assert.equal((await cli(['info'])).api.writesAvailable, allowed && process.platform !== 'win32', `${label} availability on ${version} (#24)`);
    }
    configure({ lab: { ...profile, writes: { allowWrites: false, operations: ['deleteNetwork'] } } });
    assert.equal((await cli(['info'])).api.writesAvailable, false, 'Standing write permission is required');
    configure({ lab: { ...profile, writes: { allowWrites: true, operations: ['updateNetwork', 'updateNetwork:GATEWAY'] } } });
    assert.equal((await cli(['info'], 0, { UNIFI_AXI_READ_ONLY: 'true' })).api.writesAvailable, false, 'Read-only override wins over grants');
    configure({ lab: profile });
    assert.equal((await cli(['info'], 0, { UNIFI_AXI_HOSTED: '1', UNIFI_AXI_READ_ONLY: 'false' })).api.writesAvailable, false,
      'Hosted runs without a write setting keep writes refused');
    configure({ lab: { ...profile, writes: { allowWrites: true } } });
    assert.equal((await cli(['info'], 0, { UNIFI_AXI_HOSTED: '1', UNIFI_AXI_READ_ONLY: 'false' })).api.writesAvailable, process.platform !== 'win32',
      'Hosted runs follow an explicit write setting');
    configure({ lab: profile });
  }

  seed(serve);
  const selected = await cli(['--profile', 'lab', '--config', config, '--site', second.id], 0,
    { UNIFI_AXI_SITE_ID: first.id });
  assert.equal(selected.selectedSite, second.id, 'Explicit site wins over profile and environment');
  const hints = selected.help.map(hintArguments);
  for (const hint of hints) {
    assert.deepEqual(hint.slice(2), ['--profile', 'lab', '--config', config, '--site', second.id]);
  }
  const followup = hints.find(hint => hint[0] === 'site' && hint[1] === 'list');
  assert.equal((await cli(followup)).selectedSite, second.id, 'Emitted site-list hint is executable');
  const context = followup.slice(2, -2);
  assert.equal((await cli(['auth', 'status', ...context])).auth.profile, 'lab');
  assert.equal((await cli(['config', 'path', ...context])).config.path, config);
  for (const command of [[], ['site', 'list']]) {
    seed(request => request.url.endsWith('/info') ? { applicationVersion: version } : {});
    const rejected = await cli([...command, '--profile', 'lab', '--config', config, '--site', second.id], 1);
    assert.equal(rejected.error.code, 'RESPONSE_INVALID');
    const recovery = rejected.help.map(hintArguments);
    assert.deepEqual(recovery[0], ['auth', 'status', ...context]);
    assert.deepEqual(recovery[1], ['profile', 'configure', ...context, '--file', '<absolute-profile-json>']);
    assert.deepEqual(recovery[2], ['site', 'list', ...context, '--site', second.id]);
    assert.equal((await cli(recovery[0])).auth.profile, 'lab');
    assert.equal((await cli(['config', 'path', ...recovery[0].slice(2)])).config.path, config);
    seed(serve);
    assert.equal((await cli(recovery[2])).selectedSite, second.id);
  }
  configure({ lab: { ...profile, apiContract: '10.6.109' } });
  assert.deepEqual((await cli(['info'])).api,
    { applicationVersion: version, contract: version, status: 'verified', writesAvailable: process.platform !== 'win32' },
    'Observed known version wins over the profile contract override');
  configure({ lab: trusted });
  seed(serve);
  const ambiguous = await cli([], 1);
  assert.equal(ambiguous.error.code, 'SITE_AMBIGUOUS');
  assert.deepEqual(ambiguous.sites, records);
  assert.equal(requests().some(request => /\/sites\//.test(request.path)), false, 'Ambiguity sends no site-specific request');
  assert.equal((await cli(['site', 'list'])).selectedSite, null, 'Site discovery works before selecting a site');
  records = [first];
  assert.equal((await cli([])).selectedSite, first.id);
  records = [];
  const empty = await cli(['site', 'list']);
  assert.deepEqual(empty.sites, []);
  assert.equal(empty.count, 0);
  assert.equal(empty.totalCount, 0);
  assert.equal(empty.complete, true);
  assert.equal((await cli([], 1)).error.code, 'SITE_REQUIRED');

  records = [first, second];
  seed(serve);
  records = Array.from({ length: 30 }, (_, index) => ({ ...first, id: `9361553d-e20d-45b8-a516-${String(index).padStart(12, '0')}` }));
  const bounded = await cli(['--profile', 'lab', '--config', config, '--site', first.id]);
  assert.equal(bounded.sites.length, 25);
  assert.deepEqual(bounded.truncation, { truncated: true, originalCount: 30,
    fullCommand: `unifi-axi site list --profile lab --config '${config}'` });
  assert.equal((await cli(['site', 'list'])).sites.length, 30);
  seed(request => request.url.endsWith('/info') ? { applicationVersion: '11.0.97', description: 'a'.repeat(1500),
    passphrase: 'synthetic-secret' } : serve(request));
  const short = await cli(['info']);
  assert.deepEqual(short.textTruncation.fields, [{ path: '/information/description', originalSize: 1500 }]);
  const full = await cli(['info', '--full']);
  assert.equal(full.information.description, 'a'.repeat(1500));
  assert.equal(full.information.passphrase, '[REDACTED]');
  records = [first, second];
  seed(serve);
  const page = await cli(['site', 'list', '--offset', '1', '--limit', '1']);
  assert.deepEqual(page.sites, [second]);
  assert.equal(page.count, 1);
  assert.equal(page.totalCount, 2);
  assert.equal(page.complete, true);
  for (const offset of [2, 5]) {
    const beyond = await cli(['site', 'list', '--offset', String(offset)]);
    assert.deepEqual(beyond.sites, []);
    assert.equal(beyond.offset, offset);
    assert.equal(beyond.count, 0);
    assert.equal(beyond.totalCount, 2);
    assert.equal(beyond.complete, true);
  }
  const metadata = await cli(['site', 'list', '--limit', '0']);
  assert.deepEqual(metadata.sites, []);
  assert.equal(metadata.totalCount, 2);
  assert.equal(metadata.complete, false);
  assert.equal(requests().every(request => request.method === 'GET'), true);

  for (version of ['11.0.98', '11.1.62', '11.2.0', '10.6.110', '99.0.1']) {
    for (const args of [['info'], ['doctor'], ['site', 'list'], []]) {
      seed(serve);
      const result = await cli(args, 1);
      assert.equal(result.error.code, 'UNVERIFIED_API_VERSION');
      assert.deepEqual(result.api, { applicationVersion: version, contract: null, status: 'unverified', writesAvailable: false });
      assert.equal(requests().length, 1, 'Unknown versions stop after version bootstrap');
    }
  }
  configure({ lab: { ...profile, apiContract: '11.0.97', writes: { allowWrites: true, operations: ['updateNetwork', 'updateNetwork:GATEWAY'] } } });
  const investigated = await cli([]);
  assert.deepEqual(investigated.api, { applicationVersion: version, contract: '11.0.97', status: 'unverified', writesAvailable: false });
  seed(serve);
  assert.equal((await cli(['device', 'adopt', '--site', first.id], 1)).error.code, 'UNVERIFIED_API_VERSION');
  assert.equal(requests().length, 1, 'Unknown-version writes stop after bootstrap even with an explicit contract and write settings');
  assert.equal(requests()[0].method, 'GET');

  configure({ lab: profile });
  for (const malformed of [null, {}, { applicationVersion: 11 }, { data: { applicationVersion: '11.0.97' } }]) {
    seed(() => malformed);
    assert.equal((await cli(['info'], 1)).error.code, 'RESPONSE_INVALID');
  }
  version = '11.0.97';
  for (const [bad, code] of [
    [{}, 'RESPONSE_INVALID'],
    [{ offset: 0, limit: 25, count: 1, totalCount: 1, data: [{ ...first, id: 'not-a-uuid' }] }, 'RESPONSE_INVALID'],
    [{ offset: 0, limit: 25, count: 1, totalCount: 1, data: [{ id: first.id, name: first.name }] }, 'RESPONSE_INVALID'],
    [{ offset: 0, limit: 25, count: 0, totalCount: 1, data: [] }, 'READ_INCOMPLETE'],
    [{ offset: 0, limit: 25, count: 1, totalCount: 0, data: [first] }, 'READ_INCOMPLETE'],
    [{ offset: 0, limit: 25, count: '1', totalCount: 1, data: [first] }, 'RESPONSE_INVALID'],
  ]) {
    seed(request => request.url.endsWith('/info') ? { applicationVersion: version } : bad);
    const rejected = await cli(['site', 'list'], 1);
    assert.equal(rejected.error.code, code);
    assert.equal(rejected.api.applicationVersion, '11.0.97', 'Site failures retain bootstrap version context');
  }
}
