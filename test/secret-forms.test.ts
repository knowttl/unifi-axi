import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hideSecrets } from '../dist/internal-context.js';
import { Redactor } from '../dist/security.js';

// The stored API key in every percent-escape case, and the secrets notice for
// every value type. Synthetic values only.
let count = 0;
const mixed = (text: string) => text.replace(/%[0-9A-F]{2}/g, escape => count++ % 2 ? escape.toLowerCase() : escape);
const lower = (text: string) => text.replace(/%[0-9A-F]{2}/g, escape => escape.toLowerCase());

test('redacts the API key with percent escapes in lower or mixed case, single, double and form encoded', () => {
  const key = 'synthetic?api>key/1 two';
  const redactor = new Redactor();
  redactor.register(key);
  for (const change of [lower, mixed]) {
    const forms = [encodeURIComponent(key), encodeURIComponent(encodeURIComponent(key)), new URLSearchParams({ key }).toString().slice(4)].map(change);
    assert.match(forms.join(' '), /%[0-9a-f]{2}/);
    for (const form of forms) assert.equal(redactor.text(`seen ${form} end`), 'seen [REDACTED] end', form);
  }
  assert.equal(redactor.text('path%2fother%3F'), 'path%2fother%3F');
});

for (const before of ['%', '%2', '%2f', '%%', '100%a', 'a%af']) {
  test(`redacts the API key right after ${before}`, () => {
    for (const key of ['abc?def/ghi+1:2', '2f?bar>key/1+2', 'key10?a>b/c+d~']) {
      const redactor = new Redactor();
      redactor.register(key);
      for (const form of [key, encodeURIComponent(key), mixed(encodeURIComponent(key)), lower(encodeURIComponent(key))]) {
        assert.equal(redactor.text(`x ${before}${form} ${before}`), `x ${before}[REDACTED] ${before}`, `${before} ${form}`);
      }
    }
  });
}

test('hides a whole JWT that carries the API key in base64, at every alignment', () => {
  const key = 'synthetic-key-0123456789', part = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const redactor = new Redactor();
  redactor.register(key);
  for (const pad of ['', 'a', 'ab']) {
    for (const jwt of [`${part({ alg: 'none' })}.${part({ pad, key, sub: 'x' })}.c2lnbmF0dXJl`, `${part({ alg: 'none', pad, key })}.${part({ sub: 'x' })}.c2lnbmF0dXJl`]) {
      assert.equal(redactor.payload(`bad ${jwt} end`), 'bad [REDACTED] end', jwt);
      assert.equal(redactor.payload(`bad ${key}${jwt} end`), 'bad [REDACTED][REDACTED] end', jwt);
    }
  }
  assert.equal(redactor.payload(`echo ${Buffer.from(key).toString('base64')} end`), `echo [REDACTED] end`);
});

test('finds every form in the original text, so hiding one part never uncovers another', () => {
  const jwt = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.', key = 'abc/def?SyntheticTail01', twice = encodeURIComponent(encodeURIComponent(key));
  const hidden = (secrets: string[], text: string) => {
    const redactor = new Redactor();
    for (const secret of secrets) redactor.register(secret);
    return redactor.payload(`x ${text} y`);
  };
  const plain = 'SyntheticKey0123456789abcdefXYZ_', encoded = Buffer.from(plain).toString('base64').replace(/.=*$/, '');
  for (const short of ['G', encoded.slice(8, 12)]) assert.match(hidden([plain, short], encoded) as string, /^x \[REDACTED\].? y$/, short);
  for (const form of [twice, lower(encodeURIComponent(key)), new URLSearchParams({ key }).toString().slice(4)]) {
    assert.equal(hidden([key], jwt + form), 'x [REDACTED] y', form);
    assert.equal(hidden([key], `${form}${jwt}sign`), 'x [REDACTED][REDACTED] y', form);
  }
  assert.equal(hidden(['synthetickey%'], encodeURIComponent(encodeURIComponent('synthetickey%'))), 'x [REDACTED] y');
  assert.equal(hidden(['key-a', 'key-akey'], 'key-akey-a'), 'x [REDACTED] y');
});

test('hiding stays linear when the secret and the text repeat', () => {
  const redactor = new Redactor();
  for (const secret of ['a', 'aaaaaaaaaaaaaaaaaaaa', 'eyJa.a.a']) redactor.register(secret);
  const started = performance.now();
  for (const text of ['a'.repeat(300_000), 'eyJa.'.repeat(60_000), 'sig='.repeat(75_000), '%2525'.repeat(60_000)]) redactor.payload(text);
  assert.ok(performance.now() - started < 5_000);
});

test('a hidden password of any value type raises the notice, and an empty one does not', () => {
  for (const value of [1234, true, { raw: 'synthetic' }, ['synthetic'], 'synthetic-password']) {
    const redactor = new Redactor();
    assert.deepEqual(redactor.payload({ password: value }), { password: '[REDACTED]' });
    assert.equal(redactor.vendorSecretsHidden, true, JSON.stringify(value));
  }
  for (const value of [null, undefined]) {
    const redactor = new Redactor();
    redactor.payload({ password: value });
    assert.equal(redactor.vendorSecretsHidden, false);
  }
});

test('a hosted run without the switch keeps the earlier notice, which only a hidden string raised', () => {
  for (const [value, notice] of [[1234, false], [{ raw: 'synthetic' }, false], ['synthetic-password', true]] as const) {
    const redactor = new Redactor();
    redactor.keepEarlierNotice();
    assert.deepEqual(redactor.payload({ password: value }), { password: '[REDACTED]' });
    assert.equal(redactor.vendorSecretsHidden, notice);
  }
});

test('an undefined value under a secret field name is not reported as a hidden secret', () => {
  const redactor = new Redactor();
  const hidden = hideSecrets({ x_secret: undefined, password: undefined }) as Record<string, unknown>;
  assert.deepEqual(hidden, { x_secret: undefined, password: undefined });
  redactor.payload(hidden);
  assert.equal(redactor.vendorSecretsHidden, false);
});
