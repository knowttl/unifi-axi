import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { application, sites } from './application.js';
import { internalVersions, namedOperations, type InternalOperation } from './internal-catalogue.js';
import internalSchema11161 from './internal-schemas-11.1.61.json' with { type: 'json' };
import { PrivateFiles } from './private-file.js';
import { internalApiEnabled, internalWriteAllowed, Profiles, type Selection } from './profiles.js';
import { hideVendorSecret, secretKeyPattern, ToolError, type Redactor } from './security.js';
import { assertSafeSiteReference, readInternalJson, UpstreamError, type InternalSurface, type PeerIdentity } from './transport.js';
import type { Intent } from './write-journal.js';
import { digest } from './write-journal.js';

const macPattern = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
const objectIdPattern = /^[a-fA-F0-9]{24}$/;

export const internalOptInHelp = 'Enable the unofficial internal API in the selected profile with "internalApi": { "enabled": true } (or UNIFI_AXI_INTERNAL_API=\'{"enabled":true}\' for an environment profile).';

export interface SchemaProperty {
  type?: string;
  nullable?: boolean;
  pattern?: string;
  format?: string;
  // With a format: literals accepted in its place, and whether a leading ! may negate the value.
  allow?: string[];
  negatable?: boolean;
  const?: unknown;
  maxLength?: number;
  minimum?: number;
  maximum?: number;
  enum?: unknown[];
  required?: string[];
  additionalProperties?: boolean;
  properties?: Record<string, SchemaProperty>;
  items?: SchemaProperty;
  $ref?: string;
}

export interface InternalSchemaBundle {
  version: string;
  apiSurface: 'internal';
  unofficial?: boolean;
  transportPrefix: string;
  schemas: Record<string, SchemaProperty>;
}

const schemaBundles: Record<string, InternalSchemaBundle> = {
  '11.1.61': internalSchema11161 as InternalSchemaBundle,
};

const schemaHashes: Record<string, string> = {
  '11.1.61': createHash('sha256')
    .update(readFileSync(new URL('./internal-schemas-11.1.61.json', import.meta.url)))
    .digest('hex'),
};

export interface InternalUserRecord {
  _id: string;
  mac: string;
  site_id?: string | null;
  name?: string | null;
  hostname?: string | null;
  note?: string | null;
  use_fixedip?: boolean | null;
  fixed_ip?: string | null;
  network_id?: string | null;
  local_dns_record_enabled?: boolean | null;
  local_dns_record?: string | null;
  blocked?: boolean | null;
  [key: string]: unknown;
}

// The address family, or 0. A zone names an interface of one host, so a controller setting never carries one.
export const ipFamily = (value: string): number => value.includes('%') ? 0 : isIP(value);

// The address family of a well-formed CIDR subnet, or 0.
export function cidrFamily(value: string): number {
  const [address = '', prefix = '', ...extra] = value.split('/');
  const family = ipFamily(address);
  return !extra.length && /^\d{1,3}$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128) ? family : 0;
}

const ipv4 = (value: string): boolean => ipFamily(value) === 4;
// The only place that says what an IPv4 value is. A schema names a format rather than spelling out a pattern.
const stringFormats: Record<string, { expected: string; accepts: (value: string) => boolean }> = {
  ipv4: { expected: 'IPv4 address', accepts: ipv4 },
  'ipv4-subnet': { expected: 'IPv4 subnet', accepts: value => cidrFamily(value) === 4 },
  'ipv4-match': {
    expected: 'IPv4 address, subnet or range',
    accepts: value => cidrFamily(value) === 4 || (value.split('-').length <= 2 && value.split('-').every(ipv4)),
  },
};

export function validateAgainstSchema(bundle: InternalSchemaBundle, schema: SchemaProperty, value: unknown, path = ''): string[] {
  if (schema.$ref) {
    const key = schema.$ref.replace(/^#\/schemas\//, '');
    const target = bundle.schemas[key];
    if (!target) return [`${path || '/'}: unknown schema ref ${schema.$ref}`];
    return validateAgainstSchema(bundle, target, value, path);
  }
  if (value === null && schema.nullable === true) {
    return [];
  }
  if (schema.const !== undefined && value !== schema.const) {
    return [`${path || '/'}: expected ${JSON.stringify(schema.const)}`];
  }
  if (schema.type === 'object') {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return [`${path || '/'}: expected object`];
    const record = value as Record<string, unknown>;
    const errors: string[] = [];
    for (const req of schema.required ?? []) {
      if (!Object.hasOwn(record, req) || record[req] === undefined) {
        errors.push(`${path}/${req}: required`);
      }
    }
    if (schema.additionalProperties === false && schema.properties) {
      for (const key of Object.keys(record)) {
        if (!Object.hasOwn(schema.properties, key)) {
          errors.push(`${path}/${key}: unknown property`);
        }
      }
    }
    if (schema.properties) {
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        if (Object.hasOwn(record, key) && record[key] !== undefined) {
          errors.push(...validateAgainstSchema(bundle, propSchema, record[key], `${path}/${key}`));
        }
      }
    }
    return errors;
  }
  if (schema.type === 'array') {
    if (!Array.isArray(value)) return [`${path || '/'}: expected array`];
    if (!schema.items) return [];
    const errors: string[] = [];
    for (let i = 0; i < value.length; i++) {
      errors.push(...validateAgainstSchema(bundle, schema.items, value[i], `${path}/${i}`));
    }
    return errors;
  }
  if (schema.type === 'string') {
    if (typeof value !== 'string') return [`${path || '/'}: expected string`];
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) {
      return [`${path || '/'}: does not match pattern`];
    }
    if (schema.format !== undefined) {
      const format = stringFormats[schema.format];
      if (!format) return [`${path || '/'}: expected a known format, not ${schema.format}`];
      const subject = schema.negatable ? value.replace(/^!/, '') : value;
      if (!schema.allow?.includes(subject) && !format.accepts(subject)) {
        return [`${path || '/'}: expected ${format.expected}`];
      }
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      return [`${path || '/'}: exceeds maxLength ${schema.maxLength}`];
    }
    if (schema.enum && !schema.enum.includes(value)) return [`${path || '/'}: expected one of ${schema.enum.join(', ')}`];
    return [];
  }
  if (schema.type === 'integer') {
    if (typeof value !== 'number' || !Number.isInteger(value)) return [`${path || '/'}: expected integer`];
    if ((schema.minimum !== undefined && value < schema.minimum) || (schema.maximum !== undefined && value > schema.maximum)) {
      return [`${path || '/'}: must be from ${schema.minimum} to ${schema.maximum}`];
    }
    if (schema.enum && !schema.enum.includes(value)) return [`${path || '/'}: expected one of ${schema.enum.join(', ')}`];
    return [];
  }
  if (schema.type === 'boolean') {
    if (typeof value !== 'boolean') return [`${path || '/'}: expected boolean`];
    return [];
  }
  return [];
}

export function cleanControllerText(value: string, redactor: Redactor, maxLength = 200): string {
  return String(redactor.payload(value)).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, maxLength);
}

// The controller returns VPN keys, RADIUS secrets and passwords in ordinary records.
export function hideSecrets(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(hideSecrets);
  if (!value || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([key, item]) =>
    [key, secretKeyPattern.test(key) && item !== '' && item !== null && item !== undefined && typeof item !== 'boolean' ? hideVendorSecret() : hideSecrets(item)]));
}

export function getSchemaBundle(version: string): { bundle: InternalSchemaBundle; schemaHash: string } {
  const bundle = schemaBundles[version];
  const schemaHash = schemaHashes[version];
  if (!bundle || !schemaHash || !internalVersions.includes(version as typeof internalVersions[number])) {
    throw new ToolError('UNVERIFIED_API_VERSION',
      `Internal API operations require a verified, schema-pinned Network application version (${internalVersions.join(', ')}). Observed: ${version}.`);
  }
  return { bundle, schemaHash };
}

export function metaMsgDetail(payload: unknown, redactor: Redactor): string {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return '';
  const meta = (payload as Record<string, unknown>).meta;
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return '';
  const msg = (meta as Record<string, unknown>).msg;
  if (typeof msg !== 'string' || !msg.trim()) return '';
  return ` (controller meta.msg: ${cleanControllerText(msg, redactor, 200)})`;
}

export function validateRestUserResponse(version: string, payload: unknown, redactor: Redactor): InternalUserRecord[] {
  const { bundle } = getSchemaBundle(version);
  const errors = validateAgainstSchema(bundle, bundle.schemas.restUserResponse!, payload);
  if (errors.length > 0) {
    throw new ToolError('RESPONSE_INVALID', `Internal API response does not match pinned ${version} schema: ${errors[0]}${metaMsgDetail(payload, redactor)}`);
  }
  return (payload as { data: InternalUserRecord[] }).data;
}

export function requireInternalEnabled(selected: Selection): void {
  if (!internalApiEnabled(selected.profile)) {
    throw new ToolError('INTERNAL_API_DISABLED',
      `The internal API is an unofficial controller surface and stays off by default. ${internalOptInHelp}`);
  }
}

export function requireInternalWritePolicy(selected: Selection, grants: string[]): void {
  requireInternalEnabled(selected);
  if (!internalWriteAllowed(selected.profile, grants)) {
    const named = grants.filter(grant => namedOperations.has(grant));
    throw new ToolError('WRITE_DENIED',
      `Internal writes are refused by UNIFI_AXI_READ_ONLY, by internalApi.allowWrites: false or writes.allowWrites: false, by an operations list without ${grants.join(', ')}, or in hosted execution without internalApi.allowWrites: true and an internalApi.operations list.${named.length ? ` ${named.join(', ')} is hard to undo, so internalApi.operations must name it.` : ''}`);
  }
}

export interface InternalContext {
  selected: Selection;
  secret: string;
  redactor: Redactor;
  peer: PeerIdentity;
  api: Awaited<ReturnType<typeof application>>['api'];
  version: string;
  bundle: InternalSchemaBundle;
  schemaHash: string;
  identity: string;
}

export async function internalContext(profiles: Profiles, explicit: string | undefined, redactor: Redactor): Promise<InternalContext> {
  const selected = await profiles.select(explicit);
  requireInternalEnabled(selected);
  const secret = await profiles.secret(selected.profile, redactor);
  const peer: PeerIdentity = { leaf: '', address: '' };
  const { api } = await application(selected.profile, secret, peer);
  if (api.status !== 'verified' || !api.contract) {
    throw new ToolError('UNVERIFIED_API_VERSION',
      `Internal API operations require a verified, schema-pinned Network application version (${internalVersions.join(', ')}). Observed: ${api.applicationVersion}.`);
  }
  const { bundle, schemaHash } = getSchemaBundle(api.applicationVersion);
  const identity = digest({
    apiSurface: 'internal',
    config: profiles.path,
    profile: selected.name,
    source: selected.source,
    profileSettings: selected.profile,
    credentialHash: digest(secret),
    peer,
    version: api.applicationVersion,
    schemaHash,
  });
  return { selected, secret, redactor, peer, api, version: api.applicationVersion, bundle, schemaHash, identity };
}

export interface ResolvedSite {
  id: string;
  internalReference: string;
}

export async function resolveInternalSite(ctx: InternalContext, explicitSite?: string): Promise<ResolvedSite> {
  const listing = await sites(ctx.selected.profile, ctx.secret, {}, ctx.version, ctx.peer);
  const requested = explicitSite ?? ctx.selected.profile.siteId;
  if (requested !== undefined) {
    const match = listing.sites.find(site =>
      site.id.toLowerCase() === requested.toLowerCase() || site.internalReference === requested);
    if (!match) throw new ToolError('NOT_FOUND', 'Selected site was not found on the controller.');
    return { id: match.id.toLowerCase(), internalReference: assertSafeSiteReference(match.internalReference) };
  }
  if (listing.sites.length === 0) throw new ToolError('SITE_REQUIRED', 'No local sites are available.');
  if (listing.sites.length > 1) throw new ToolError('SITE_AMBIGUOUS', 'Multiple sites are available. Select one with --site <site-id>.');
  return { id: listing.sites[0]!.id.toLowerCase(), internalReference: assertSafeSiteReference(listing.sites[0]!.internalReference) };
}

export async function fetchUsers(ctx: InternalContext, siteReference: string): Promise<InternalUserRecord[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, '/rest/user', undefined, ctx.peer);
  return validateRestUserResponse(ctx.version, payload, ctx.redactor);
}

export async function fetchUserById(ctx: InternalContext, siteReference: string, userId: string): Promise<InternalUserRecord | undefined> {
  try {
    const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, `/rest/user/${encodeURIComponent(userId)}`, undefined, ctx.peer);
    const records = validateRestUserResponse(ctx.version, payload, ctx.redactor);
    const exact = records.find(row => row._id.toLowerCase() === userId.toLowerCase());
    if (records.length > 0 && !exact) {
      throw new ToolError('RESPONSE_INVALID', '/data/0/_id: response does not match the requested user.');
    }
    return exact;
  } catch (error) {
    if (error instanceof UpstreamError && error.upstream.status === 404) return undefined;
    throw error;
  }
}

export function normalizeMac(value: string, flagName: string): string {
  if (!macPattern.test(value)) {
    throw new ToolError('INVALID_ARGUMENT', `Invalid ${flagName}: expected a colon-separated MAC address (aa:bb:cc:dd:ee:ff).`);
  }
  return value.toLowerCase();
}

export function normalizeUserId(value: string): string {
  if (!objectIdPattern.test(value)) {
    throw new ToolError('INVALID_ARGUMENT', 'Invalid --user-id: expected a 24-character hexadecimal UniFi user ID.');
  }
  return value.toLowerCase();
}

export async function readBodyFile(command: string, filePath: string | undefined): Promise<unknown> {
  if (!filePath) throw new ToolError('INVALID_ARGUMENT', `${command} requires --body-file <path>.`);
  let text: string;
  try {
    text = await new PrivateFiles().read(filePath, true);
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError('INVALID_ARGUMENT', 'Unable to read the request body file. Check that the file exists and is readable.');
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new ToolError('INVALID_ARGUMENT', 'Request body file must contain valid JSON.');
  }
}

export interface InternalChange {
  method: 'PUT' | 'POST' | 'DELETE';
  surface: InternalSurface;
  subpath: string;
  site: ResolvedSite;
  target: string | null;
  body: Record<string, unknown> | undefined;
  // Bytes to send in place of the JSON body, which then only describes them.
  upload?: { contentType: string; data: Buffer };
  // The controller state the confirmation covers. A change to it after the preview refuses the write.
  state: unknown;
  binding: string;
  projection: Record<string, unknown>;
  grants: string[];
  noop: boolean;
  switchPort?: { mac: string; port: number };
}

export interface ChangeKind {
  prepare(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, values: Record<string, string>): Promise<InternalChange>;
  // Whether a replayed request ID names the same request. Operation, confirmation, identity and site already match.
  matches(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, values: Record<string, string>, previous: Intent): Promise<boolean>;
  // Checks the controller's reply and returns the ID the write applies to.
  acknowledge(ctx: InternalContext, operation: InternalOperation, response: unknown, record: Intent): string | null;
  // Whether a controller read shows the change.
  verify(ctx: InternalContext, siteReference: string, record: Intent): Promise<boolean>;
  // Reply fields the caller needs once. They are never journaled.
  result?(operation: InternalOperation, response: unknown): Record<string, unknown>;
}
