import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';
import { validateAgainstSchema, type InternalSchemaBundle, type SchemaProperty } from '../dist/internal-context.js';

const source = new URL('../src/', import.meta.url);
const files = readdirSync(source).filter(name => /^internal-.*schemas-.*\.json$/.test(name));

// Every string schema in every pinned file, named by file, schema and property path.
function strings(): [string, InternalSchemaBundle, SchemaProperty][] {
  return files.flatMap(file => {
    const bundle = JSON.parse(readFileSync(new URL(file, source), 'utf8')) as InternalSchemaBundle;
    const walk = (schema: SchemaProperty, path: string): [string, InternalSchemaBundle, SchemaProperty][] => [
      ...(schema.type === 'string' ? [[`${file}:${path}`, bundle, schema] as [string, InternalSchemaBundle, SchemaProperty]] : []),
      ...Object.entries(schema.properties ?? {}).flatMap(([key, child]) => walk(child, `${path}.${key}`)),
      ...(schema.items ? walk(schema.items, `${path}[]`) : []),
    ];
    return Object.entries(bundle.schemas).flatMap(([name, schema]) => walk(schema, name));
  });
}

const outOfRange = ['999.999.999.999', '256.1.1.1', '1.1.1.256', '256.1.1.1/24', '1.1.1.1/33', '!256.1.1.1', '1.1.1.1-256.1.1.1'];
const samples: Record<string, string> = { ipv4: '192.168.10.7', 'ipv4-subnet': '192.168.10.0/24', 'ipv4-match': '192.168.10.1-192.168.10.9' };

test('no pinned schema spells out an IPv4 pattern that accepts out of range values', () => {
  assert.ok(files.length >= 3);
  for (const [name, bundle, schema] of strings()) {
    // A pattern that takes ordinary words is not an address pattern.
    if (schema.pattern === undefined || validateAgainstSchema(bundle, schema, 'example').length === 0) continue;
    for (const value of outOfRange) {
      assert.notEqual(validateAgainstSchema(bundle, schema, value).length, 0, `${name} accepts ${value}: declare an ipv4 format instead of a pattern`);
    }
  }
});

test('every IPv4 field refuses out of range values and accepts what it allows', () => {
  const found: Record<string, string[]> = {};
  for (const [name, bundle, schema] of strings()) {
    if (schema.format === undefined) continue;
    const field = name.slice(name.indexOf(':') + 1);
    const allowed = [...(schema.allow ?? []), ...(schema.negatable ? (schema.allow ?? []).map(value => `!${value}`) : [])];
    (found[schema.format] ??= []).push(`${field}${schema.allow ? `=${schema.allow.join('|')}` : ''}`);
    for (const value of [samples[schema.format]!, ...allowed]) assert.deepEqual(validateAgainstSchema(bundle, schema, value), [], `${field} ${value}`);
    for (const value of [...outOfRange, 'example', 'fe80::1%eth0']) assert.notEqual(validateAgainstSchema(bundle, schema, value).length, 0, `${field} ${value}`);
  }
  assert.deepEqual(Object.fromEntries(Object.entries(found).map(([format, fields]) => [format, fields.sort()])), {
    ipv4: [
      'natRule.ip_address', 'portForward.destination_ip=any', 'portForward.fwd', 'radiusConfig.acct_servers[].ip', 'radiusConfig.auth_servers[].ip',
      'setClientReservationRequest.fixed_ip', 'setClientReservationWire.fixed_ip', 'syslog.ip=', 'threatSettings.honeypot[].ip_address',
      'vpnConfig.dhcpd_dns_1=', 'vpnConfig.dhcpd_dns_2=', 'vpnConfig.dhcpd_start=', 'vpnConfig.dhcpd_stop=', 'vpnConfig.ipsec_local_ip=any',
      'vpnConfig.l2tp_local_wan_ip=any', 'vpnConfig.openvpn_local_address', 'vpnConfig.openvpn_local_wan_ip=any', 'vpnConfig.openvpn_remote_address',
      'vpnConfig.wireguard_local_wan_ip=any', 'wanConfig.wan_dns1=', 'wanConfig.wan_dns2=', 'wanConfig.wan_gateway', 'wanConfig.wan_ip', 'wanConfig.wan_netmask',
    ],
    'ipv4-match': ['natRule.destination_filter.address', 'natRule.source_filter.address', 'portForward.src=any'],
    'ipv4-subnet': ['vpnConfig.ip_subnet', 'vpnConfig.remote_vpn_subnets[]'],
  });
});

test('a format the validator does not know refuses every value', () => {
  const bundle = { version: 'x', apiSurface: 'internal', transportPrefix: '', schemas: {} } satisfies InternalSchemaBundle;
  assert.notEqual(validateAgainstSchema(bundle, { type: 'string', format: 'ipv4-adress' }, '192.168.10.7').length, 0);
});

test('a format the validator does not know refuses an allowed literal', () => {
  const bundle = { version: 'x', apiSurface: 'internal', transportPrefix: '', schemas: {} } satisfies InternalSchemaBundle;
  const schema = { type: 'string', format: 'ipv4-adress', allow: ['any'], negatable: true };
  for (const value of ['any', '!any']) assert.notEqual(validateAgainstSchema(bundle, schema, value).length, 0, value);
});
