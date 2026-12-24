import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { before, test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
let profiles: typeof import('../dist/profiles.js');
let security: typeof import('../dist/security.js');

before(async () => {
  const build = spawnSync('pnpm', ['build'], { cwd: root, encoding: 'utf8', timeout: 60_000 });
  assert.ifError(build.error);
  assert.equal(build.status, 0, `${build.stdout}\n${build.stderr}`);
  profiles = await import('../dist/profiles.js');
  security = await import('../dist/security.js');
});

const origin = 'https://controller.invalid';
function withEnv<T>(env: Record<string, string | undefined>, run: () => T): T {
  const saved = Object.fromEntries(Object.keys(env).map(key => [key, process.env[key]]));
  for (const [key, value] of Object.entries(env)) if (value === undefined) delete process.env[key]; else process.env[key] = value;
  try { return run(); } finally {
    for (const [key, value] of Object.entries(saved)) if (value === undefined) delete process.env[key]; else process.env[key] = value;
  }
}

test('writes are allowed without a setting and existing restrictions keep their meaning', () => {
  const grants = ['createNetwork', 'createNetwork:GATEWAY'];
  for (const [label, writes, standalone, hosted] of [
    ['no setting', undefined, true, false],
    ['empty object', {}, true, false],
    ['allowWrites true without a list', { allowWrites: true }, true, true],
    ['allowWrites false', { allowWrites: false }, false, false],
    ['allowWrites false with a matching list', { allowWrites: false, operations: grants }, false, false],
    ['list with every grant', { allowWrites: true, operations: grants }, true, true],
    ['list missing the variant', { allowWrites: true, operations: ['createNetwork'] }, false, false],
    ['empty list', { allowWrites: true, operations: [] }, false, false],
    ['list without allowWrites', { operations: grants }, true, false],
  ] as const) {
    const profile = { origin, apiKey: { env: 'KEY' }, ...(writes ? { writes } : {}) } as Parameters<typeof profiles.writeAllowed>[0];
    withEnv({ UNIFI_AXI_HOSTED: undefined, UNIFI_AXI_READ_ONLY: undefined }, () =>
      assert.equal(profiles.writeAllowed(profile, [...grants]), standalone, `standalone ${label}`));
    withEnv({ UNIFI_AXI_HOSTED: '1', UNIFI_AXI_READ_ONLY: 'false' }, () =>
      assert.equal(profiles.writeAllowed(profile, [...grants]), hosted, `hosted ${label}`));
    for (const value of ['1', 'true', 'TRUE']) {
      withEnv({ UNIFI_AXI_HOSTED: undefined, UNIFI_AXI_READ_ONLY: value }, () =>
        assert.equal(profiles.writeAllowed(profile, [...grants]), false, `read-only ${value} wins for ${label}`));
    }
  }
});

test('profile validation accepts the optional write forms and the separate secrets and export settings', () => {
  const base = { origin, apiKey: { env: 'KEY' } };
  for (const extra of [{ writes: {} }, { writes: { allowWrites: true } }, { writes: { operations: [] } },
    { showSecrets: true }, { allowSecretExport: true }, { showSecrets: false, allowSecretExport: false },
    { showSecrets: true, allowSecretExport: false }, { showSecrets: false, allowSecretExport: true }]) {
    profiles.validateProfile({ ...base, ...extra });
  }
  for (const extra of [{ writes: { allowWrites: 'yes' } }, { writes: { operations: 'createNetwork' } },
    { showSecrets: 'true' }, { allowSecretExport: 'true' }]) {
    assert.throws(() => profiles.validateProfile({ ...base, ...extra }), { code: 'CONFIG_INVALID' });
  }
  for (const [settings, shown, exported] of [
    [{}, false, false],
    [{ showSecrets: true }, true, true],
    [{ allowSecretExport: true }, false, true],
    [{ showSecrets: false, allowSecretExport: true }, false, true],
    [{ showSecrets: true, allowSecretExport: false }, true, true],
    [{ showSecrets: false, allowSecretExport: false }, false, false],
  ] as const) {
    const profile = profiles.validateProfile({ ...base, ...settings });
    assert.equal(profiles.secretsShown(profile), shown, `shown for ${JSON.stringify(settings)}`);
    assert.equal(profiles.exportAllowed(profile), exported, `export for ${JSON.stringify(settings)}`);
  }
});

test('environment profiles read UNIFI_AXI_SHOW_SECRETS and reject other values', async () => {
  const env = { UNIFI_AXI_ORIGIN: origin, UNIFI_AXI_API_KEY: 'synthetic' };
  const select = (extra: Record<string, string>) => new profiles.Profiles('/nonexistent/config.json', undefined, { ...env, ...extra }).select();
  assert.equal((await select({})).profile.showSecrets, undefined);
  assert.equal((await select({ UNIFI_AXI_SHOW_SECRETS: 'true' })).profile.showSecrets, true);
  assert.equal((await select({ UNIFI_AXI_SHOW_SECRETS: '0' })).profile.showSecrets, false);
  await assert.rejects(select({ UNIFI_AXI_SHOW_SECRETS: 'yes' }), { code: 'CONFIG_INVALID' });
});

test('vendor secret keys show only when switched on while credential keys and the API key stay hidden', () => {
  const sample = { passphrase: 'wifi-pass', password: 'guest-pass', apiKey: 'other-key', token: 'other-token', note: 'stored-key-value' };
  const hidden = new security.Redactor();
  hidden.register('stored-key-value');
  assert.deepEqual(hidden.payload(sample), { passphrase: '[REDACTED]', password: '[REDACTED]', apiKey: '[REDACTED]', token: '[REDACTED]', note: '[REDACTED]' });
  const shown = new security.Redactor();
  shown.register('stored-key-value');
  shown.showVendorSecrets();
  assert.deepEqual(shown.payload(sample), { passphrase: 'wifi-pass', password: 'guest-pass', apiKey: '[REDACTED]', token: '[REDACTED]', note: '[REDACTED]' });
});

// The former patterns, kept here to prove the linear scans redact at least as much.
const formerPem = /-----BEGIN [\s\S]*?-----END [^-]+-----/g;
const formerJwt = /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g;
const mask = (match: string) => '\u0000'.repeat(match.length);

test('linear PEM and JWT redaction covers every character the former patterns covered', () => {
  const pieces = ['-----BEGIN ', '-----END ', '-----', '-', 'KEY', ' ', '\n', 'eyJ', '.', 'a', 'Z9', '_', '+', 'x'];
  let seed = 7;
  const random = () => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
  for (let round = 0; round < 20_000; round++) {
    let text = '';
    for (let count = Math.floor(random() * 24); count > 0; count--) text += pieces[Math.floor(random() * pieces.length)];
    const before = text.replace(formerPem, mask).replace(formerJwt, mask);
    const after = security.redactJwts(security.redactPemBlocks(text, mask), mask);
    assert.equal(after.length, text.length);
    for (let index = 0; index < text.length; index++) {
      if (before[index] === '\u0000') assert.equal(after[index], '\u0000', `Former redaction kept at ${index}: ${JSON.stringify(text)}`);
    }
  }
  assert.equal(security.redactPemBlocks('a -----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY----- b'), 'a [REDACTED] b');
  assert.equal(security.redactJwts('x eyJa.b.c y eyJnodots'), 'x [REDACTED] y eyJnodots');
});

test('redaction stays fast on large hostile input', () => {
  const redactor = new security.Redactor();
  for (const text of ['-----BEGIN '.repeat(100_000), `-----BEGIN ${'-----END -'.repeat(100_000)}`, 'eyJ'.repeat(300_000),
    `-${'eyJa.'.repeat(200_000)}`, '-eyJa'.repeat(100_000), `${'-----BEGIN x'.repeat(50_000)}-----END x-----`]) {
    const start = performance.now();
    redactor.payload(text);
    const elapsed = performance.now() - start;
    assert.ok(elapsed < 1_000, `Redaction took ${Math.round(elapsed)} ms on ${text.length} characters`);
  }
});

test('the redactor records a hidden vendor secret only when one was hidden in the value it redacted', () => {
  const redactor = new security.Redactor();
  redactor.register('stored-key-value');
  for (const value of [{ name: '[REDACTED]' }, { echo: 'stored-key-value' }, { apiKey: 'other', token: 'other' },
    { note: 'eyJa.b.c' }, { note: '-----BEGIN KEY-----\nx\n-----END KEY-----' }, { rows: [] }]) {
    redactor.payload(value);
    assert.equal(redactor.vendorSecretsHidden, false, JSON.stringify(value));
  }
  for (const value of [{ code: security.hideVendorSecret() }, { rows: [{ securityConfiguration: { passphrase: 'wifi-pass' } }] }]) {
    assert.equal(JSON.stringify(redactor.payload(value)).includes('wifi-pass'), false);
    assert.equal(redactor.vendorSecretsHidden, true, JSON.stringify(value));
  }
  redactor.payload({ name: 'later' });
  assert.equal(redactor.vendorSecretsHidden, false, 'Each payload call starts afresh');
  assert.equal(JSON.stringify({ code: security.hideVendorSecret() }), '{"code":"[REDACTED]"}', 'A stray marker still serializes hidden');
  const shown = new security.Redactor();
  shown.showVendorSecrets();
  assert.deepEqual(shown.payload({ passphrase: 'wifi-pass' }), { passphrase: 'wifi-pass' });
  assert.equal(shown.vendorSecretsHidden, false);
});

test('the stored key is redacted in base64, base64url, double URL-encoded and form-encoded text', () => {
  const key = 'k3y+/?&= value~~>>?';
  const redactor = new security.Redactor();
  redactor.register(key);
  for (const prefix of ['', 'a', 'ab', 'abc']) {
    const base64 = Buffer.from(`${prefix}${key}tail`).toString('base64');
    for (const encoded of [base64, base64.replaceAll('+', '-').replaceAll('/', '_')]) {
      const text = `reason ${encoded} end`;
      const redacted = redactor.text(text);
      const removed = text.length - redacted.replace('[REDACTED]', '').length;
      assert.ok(removed >= Math.floor(Buffer.byteLength(key) * 4 / 3) - 2, `All but the partial edge characters go: ${redacted}`);
    }
  }
  for (const encoded of [encodeURIComponent(encodeURIComponent(key)), new URLSearchParams({ key }).toString().slice(4)]) {
    assert.equal(redactor.text(`x ${encoded} y`), 'x [REDACTED] y', encoded);
  }
  const short = new security.Redactor();
  short.register('abc');
  assert.equal(short.text(Buffer.from('abc').toString('base64')), 'YWJj', 'Short keys register no base64 form');
});

test('stored key redaction stays in proportion to the text length', () => {
  const redactor = new security.Redactor();
  redactor.register('stored-key-value-0123456789');
  const timed = (length: number) => {
    const text = 'stored-key-value-012345678'.repeat(Math.ceil(length / 26)).slice(0, length);
    const start = performance.now();
    redactor.text(text);
    return performance.now() - start;
  };
  timed(100_000);
  const small = Math.max(timed(200_000), 1);
  assert.ok(timed(2_000_000) < small * 40, 'Ten times the text takes at most about ten times as long');
});
