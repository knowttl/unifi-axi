import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import vendorErrors from './fixtures/vendor-errors.json' with { type: 'json' };

const records = Array.from({ length: 3 }, (_, index) => ({
  id: `9361553d-e20d-45b8-a516-6948ab01001${index}`, internalReference: `lab-${index}`, name: `Lab ${index}`,
}));
const seeded = [...records, { id: '9361553d-e20d-45b8-a516-6948ab010019', internalReference: 'excluded', name: 'excluded' }];

export async function verifyReads({ cli, configure, trusted, seed, requests, installed }) {
  configure({ lab: trusted });
  const info = { applicationVersion: '11.0.97' };
  const serve = request => {
    const url = new URL(request.url, trusted.origin);
    if (url.pathname.endsWith('/info')) return info;
    assert.equal(url.searchParams.get('filter'), "name.ne('excluded')");
    const offset = Number(url.searchParams.get('offset'));
    const filtered = seeded.filter(record => record.name !== 'excluded');
    const data = filtered.slice(offset, offset + 1);
    return { offset, limit: 1, count: data.length, totalCount: filtered.length, data };
  };
  seed(serve);
  const result = await cli(['site', 'list', '--limit', '1', '--filter', "name.ne('excluded')"]);
  assert.deepEqual(result.sites, records.slice(0, 1));
  assert.deepEqual([result.count, result.totalCount, result.complete, result.nextOffset], [1, 3, false, 1]);
  assert.equal(result.selectedSite, null, 'A capped page cannot select the sole site from a larger collection');
  assert.equal(requests().length, 2, 'Explicit limit caps rows after one filtered page');
  const tail = await cli(['site', 'list', '--limit', '1', '--offset', '2', '--filter', "name.ne('excluded')"]);
  assert.deepEqual(tail.sites, records.slice(2));
  assert.equal(tail.complete, true);
  assert.equal(tail.selectedSite, null, 'The last page does not make its only row the sole available site');
  seed(request => request.url.endsWith('/info') ? info : { offset: 0, limit: 0, count: 0, totalCount: 3, data: [] });
  assert.equal((await cli(['site', 'list', '--limit', '0'])).complete, false);
  assert.equal(requests().length, 2, 'Limit zero sends one metadata request after bootstrap');

  for (const [status, after, expectedRequests] of [[401, null, 1], [429, '1', 2], [429, '999999', 1], [429, '-1', 1], [503, null, 2]]) {
    let calls = 0;
    seed((request, response) => {
      if (++calls > 1) return info;
      response.statusCode = status;
      if (after !== null) response.setHeader('Retry-After', after);
      response.end();
    });
    const started = performance.now();
    const result = await cli(['info'], expectedRequests === 1 ? 1 : 0);
    if (after === '1') assert.ok(performance.now() - started >= 1000, 'Honours safe Retry-After delta');
    assert.equal(requests().length, expectedRequests);
    if (expectedRequests === 1) assert.equal(result.error.code, 'UPSTREAM_ERROR');
    else assert.equal(result.information.applicationVersion, '11.0.97');
  }
  seed((request, response) => {
    response.writeHead(302, { Location: `${trusted.origin}/redirect-target` });
    response.end();
  });
  assert.equal((await cli(['info'], 1)).error.code, 'UPSTREAM_ERROR');
  assert.equal(requests().length, 1, 'Redirect destination receives no authenticated request');

  for (const [status, code] of [[400, 'UPSTREAM_ERROR'], [404, 'NOT_FOUND'], [500, 'UPSTREAM_ERROR']]) {
    seed((request, response) => {
      if (request.url.endsWith('/info')) return info;
      response.statusCode = status;
      response.end(JSON.stringify(vendorErrors.wifiFastRoaming));
    });
    const failure = await cli(['client', 'show', '--site', records[0].id,
      '--client-id', records[1].id], 1);
    assert.equal(failure.error.code, code);
    assert.deepEqual(failure.upstream, { status, ...vendorErrors.wifiFastRoaming });
    assert.equal(failure.help.some(hint => /auth status|profile configure/.test(hint)), false);
    if (status === 400) assert.equal(failure.help.some(hint => /site UUID/.test(hint)), true);
  }

  for (const [body, code] of [['{malformed', 'RESPONSE_INVALID'], [' '.repeat(1024 * 1024 + 1), 'READ_INCOMPLETE']]) {
    seed((request, response) => { response.end(body); });
    assert.equal((await cli(['info'], 1)).error.code, code);
    assert.equal(requests().length, 1);
  }
  seed(request => request.url.endsWith('/info') ? info : { offset: 0, limit: 1, count: 1, totalCount: 3, data: [records[0]] });
  assert.equal((await cli(['site', 'list'], 1)).error.code, 'READ_INCOMPLETE');

  const { readJson } = await import(pathToFileURL(join(installed, 'dist/transport.js')));
  const intervals = [];
  const pair = Promise.withResolvers();
  seed(async (request, response) => {
    const interval = { start: performance.now(), end: Infinity };
    intervals.push(interval);
    if (intervals.length === 2) pair.resolve(true);
    if (intervals.length === 1) {
      assert.equal(await Promise.race([pair.promise, setTimeout(5000, false, { ref: false })]), true,
        'The second authenticated read arrives while the first is still in flight');
    }
    // Synthetic server latency keeps competing reads in flight together.
    await setTimeout(30);
    interval.end = performance.now();
    response.end(JSON.stringify(info));
  });
  const settled = await Promise.allSettled(Array.from({ length: 6 }, () => readJson(trusted, 'synthetic-concurrency-key', '/v1/info')));
  for (const result of settled) if (result.status === 'rejected') throw result.reason;
  assert.equal(intervals.length, 6);
  const events = intervals.flatMap(interval => [[interval.start, 1], [interval.end, -1]]).sort((a, b) => a[0] - b[0]);
  let active = 0, peak = 0;
  for (const [, change] of events) { active += change; peak = Math.max(peak, active); }
  assert.equal(peak, 2, 'At most two authenticated reads arrive concurrently');

  seed(() => info);
  await assert.rejects(readJson(trusted, 'synthetic-budget-key', '/v1/info', { deadline: Date.now() + 30_000, bytes: 1 }),
    error => error.code === 'READ_INCOMPLETE', 'Aggregate response byte budget is enforced');

  seed((request, response) => { response.writeHead(429, { 'Retry-After': '2' }); response.end(); });
  const retried = performance.now();
  await assert.rejects(readJson(trusted, 'synthetic-budget-key', '/v1/info', { deadline: Date.now() + 1500, bytes: 1000 }),
    error => error.code === 'TIMEOUT', 'Retry delay cannot exceed the overall deadline');
  assert.ok(performance.now() - retried < 2000, 'A retry delay past the deadline is refused without waiting');
  assert.equal(requests().length, 1);

  seed((request, response) => { response.write('{'); });
  const started = performance.now();
  assert.equal((await cli(['info'], 1)).error.code, 'TIMEOUT');
  assert.ok(performance.now() - started >= 9900, 'Tool deadline, with host deadline safely longer');
}
