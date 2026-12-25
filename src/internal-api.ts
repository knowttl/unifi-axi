import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { application, sites } from './application.js';
import { internalVersions, type InternalOperation } from './internal-catalogue.js';
import internalSchema11161 from './internal-schemas-11.1.61.json' with { type: 'json' };
import { PrivateFiles } from './private-file.js';
import { internalApiEnabled, internalWriteAllowed, Profiles, type Selection } from './profiles.js';
import { ToolError, type Redactor } from './security.js';
import { assertSafeSiteReference, readInternalJson, sendInternalMutation, UpstreamError, type PeerIdentity } from './transport.js';
import { digest, rejectionMessage, WriteJournal, type Intent } from './write-journal.js';

const macPattern = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
const objectIdPattern = /^[a-fA-F0-9]{24}$/;
const networkIdPattern = /^[A-Za-z0-9_-]{1,64}$/;
const cidrPattern = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/;
const dhcpAllowedPurposes = new Set(['corporate', 'guest']);

export const internalOptInHelp = 'Enable the unofficial internal API in the selected profile with "internalApi": { "enabled": true } (or UNIFI_AXI_INTERNAL_API=\'{"enabled":true}\' for an environment profile).';

interface SchemaProperty {
  type?: string;
  nullable?: boolean;
  pattern?: string;
  format?: string;
  const?: unknown;
  maxLength?: number;
  required?: string[];
  additionalProperties?: boolean;
  properties?: Record<string, SchemaProperty>;
  items?: SchemaProperty;
  $ref?: string;
}

interface InternalSchemaBundle {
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

export interface InternalNetworkRecord {
  _id: string;
  name?: string | null;
  purpose?: string | null;
  ip_subnet?: string | null;
  dhcpd_enabled?: boolean | null;
  dhcpd_gateway_enabled?: boolean | null;
  dhcpd_gateway?: string | null;
  [key: string]: unknown;
}

export interface ReservationView {
  id: string;
  mac: string;
  use_fixedip: boolean;
  fixed_ip: string | null;
  network_id: string | null;
  name?: string;
  hostname?: string;
  note?: string;
  local_dns_record_enabled?: boolean;
  local_dns_record?: string;
}

function validateAgainstSchema(bundle: InternalSchemaBundle, schema: SchemaProperty, value: unknown, path = ''): string[] {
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
    if (schema.format === 'ipv4' && (isIP(value) !== 4 || value.includes('%'))) {
      return [`${path || '/'}: expected IPv4 address`];
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      return [`${path || '/'}: exceeds maxLength ${schema.maxLength}`];
    }
    return [];
  }
  if (schema.type === 'boolean') {
    if (typeof value !== 'boolean') return [`${path || '/'}: expected boolean`];
    return [];
  }
  return [];
}

function ipv4ToUint32(ip: string): number {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) | Number(octet)) >>> 0, 0);
}

function validateIpv4Host(ip: string): void {
  if (isIP(ip) !== 4 || ip.includes('%')) {
    throw new ToolError('INVALID_ARGUMENT', `Invalid IP address "${ip}": expected an IPv4 address.`);
  }
  const value = ipv4ToUint32(ip);
  const firstOctet = value >>> 24;
  if (value === 0 || value === 0xffffffff || firstOctet === 0 || firstOctet === 127 || firstOctet >= 224) {
    throw new ToolError('INVALID_ARGUMENT', `Invalid IP address "${ip}": reserved, loopback, broadcast, or multicast addresses cannot be assigned as a DHCP fixed IP.`);
  }
}

function cleanControllerText(value: string, redactor: Redactor, maxLength = 200): string {
  return String(redactor.payload(value)).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, maxLength);
}

function validateIpInNetwork(ip: string, network: InternalNetworkRecord, redactor: Redactor): void {
  const safeName = typeof network.name === 'string' && network.name ? cleanControllerText(network.name, redactor, 120) : '';
  const label = safeName ? `${safeName} (${network._id})` : network._id;

  if (typeof network.purpose !== 'string' || !dhcpAllowedPurposes.has(network.purpose)) {
    const safePurpose = typeof network.purpose === 'string' ? JSON.stringify(cleanControllerText(network.purpose, redactor, 64)) : JSON.stringify(network.purpose ?? null);
    throw new ToolError('INVALID_ARGUMENT',
      `Network ${label} does not run client DHCP (purpose is ${safePurpose}).`);
  }
  if (network.dhcpd_enabled !== true) {
    throw new ToolError('INVALID_ARGUMENT',
      `Network ${label} does not have DHCP enabled (dhcpd_enabled is ${JSON.stringify(network.dhcpd_enabled ?? null)}).`);
  }

  const subnet = network.ip_subnet;
  if (typeof subnet !== 'string') {
    throw new ToolError('INVALID_ARGUMENT', `Network ${label} does not define an IPv4 subnet.`);
  }
  const safeSubnet = cleanControllerText(subnet, redactor, 64);
  const match = subnet.match(cidrPattern);
  if (!match || isIP(match[1]!) !== 4) {
    throw new ToolError('RESPONSE_INVALID', `Network ${label} returned an invalid ip_subnet: ${safeSubnet}`);
  }
  const prefix = Number(match[2]);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
    throw new ToolError('RESPONSE_INVALID', `Network ${label} returned an invalid ip_subnet prefix: ${safeSubnet}`);
  }
  const subnetInt = ipv4ToUint32(match[1]!);
  if (prefix === 0 || prefix > 30 || subnetInt === 0) {
    throw new ToolError('INVALID_ARGUMENT', `Network ${label} has an unusable DHCP subnet (${safeSubnet}).`);
  }

  const ipInt = ipv4ToUint32(ip);
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  const networkAddr = (subnetInt & mask) >>> 0;
  const broadcastAddr = (networkAddr | (~mask >>> 0)) >>> 0;

  if (((ipInt & mask) >>> 0) !== networkAddr) {
    throw new ToolError('INVALID_ARGUMENT', `Address ${ip} is outside network ${label} (${safeSubnet}).`);
  }
  if (ipInt === networkAddr || ipInt === broadcastAddr) {
    throw new ToolError('INVALID_ARGUMENT', `Address ${ip} is the network or broadcast address of ${label} (${safeSubnet}).`);
  }
  if (subnetInt !== networkAddr && ipInt === subnetInt) {
    throw new ToolError('INVALID_ARGUMENT', `Address ${ip} is the gateway interface address of ${label} (${safeSubnet}).`);
  }
  if (network.dhcpd_gateway_enabled === true) {
    if (typeof network.dhcpd_gateway !== 'string' || isIP(network.dhcpd_gateway) !== 4 || network.dhcpd_gateway.includes('%')) {
      throw new ToolError('INVALID_ARGUMENT', `Network ${label} has dhcpd_gateway_enabled: true without a valid IPv4 dhcpd_gateway.`);
    }
    if (ipv4ToUint32(network.dhcpd_gateway) === ipInt) {
      throw new ToolError('INVALID_ARGUMENT', `Address ${ip} is the configured DHCP gateway (${network.dhcpd_gateway}) of ${label}.`);
    }
  }
}

function getSchemaBundle(version: string): { bundle: InternalSchemaBundle; schemaHash: string } {
  const bundle = schemaBundles[version];
  const schemaHash = schemaHashes[version];
  if (!bundle || !schemaHash || !internalVersions.includes(version as typeof internalVersions[number])) {
    throw new ToolError('UNVERIFIED_API_VERSION',
      `Internal API operations require a verified, schema-pinned Network application version (${internalVersions.join(', ')}). Observed: ${version}.`);
  }
  return { bundle, schemaHash };
}

function metaMsgDetail(payload: unknown, redactor: Redactor): string {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return '';
  const meta = (payload as Record<string, unknown>).meta;
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return '';
  const msg = (meta as Record<string, unknown>).msg;
  if (typeof msg !== 'string' || !msg.trim()) return '';
  return ` (controller meta.msg: ${cleanControllerText(msg, redactor, 200)})`;
}

function validateRestUserResponse(version: string, payload: unknown, redactor: Redactor): InternalUserRecord[] {
  const { bundle } = getSchemaBundle(version);
  const errors = validateAgainstSchema(bundle, bundle.schemas.restUserResponse!, payload);
  if (errors.length > 0) {
    throw new ToolError('RESPONSE_INVALID', `Internal API response does not match pinned ${version} schema: ${errors[0]}${metaMsgDetail(payload, redactor)}`);
  }
  return (payload as { data: InternalUserRecord[] }).data;
}

function validateRestNetworkConfResponse(version: string, payload: unknown, redactor: Redactor): InternalNetworkRecord[] {
  const { bundle } = getSchemaBundle(version);
  const errors = validateAgainstSchema(bundle, bundle.schemas.restNetworkConfResponse!, payload);
  if (errors.length > 0) {
    throw new ToolError('RESPONSE_INVALID', `Internal network configuration response does not match pinned ${version} schema: ${errors[0]}${metaMsgDetail(payload, redactor)}`);
  }
  return (payload as { data: InternalNetworkRecord[] }).data;
}

function validateWireBody(bundle: InternalSchemaBundle, schemaName: 'setClientReservationWire' | 'clearClientReservationWire', wireBody: Record<string, unknown>): void {
  const errors = validateAgainstSchema(bundle, bundle.schemas[schemaName]!, wireBody);
  if (errors.length > 0) {
    throw new ToolError('INVALID_ARGUMENT', `Outgoing internal payload does not match ${schemaName}: ${errors[0]}`);
  }
}

function toReservationView(record: InternalUserRecord): ReservationView {
  return {
    id: record._id.toLowerCase(),
    mac: record.mac.toLowerCase(),
    use_fixedip: record.use_fixedip === true,
    fixed_ip: record.use_fixedip === true && typeof record.fixed_ip === 'string' && record.fixed_ip ? record.fixed_ip : null,
    network_id: record.use_fixedip === true && typeof record.network_id === 'string' && record.network_id ? record.network_id : null,
    ...(typeof record.name === 'string' ? { name: record.name } : {}),
    ...(typeof record.hostname === 'string' ? { hostname: record.hostname } : {}),
    ...(typeof record.note === 'string' ? { note: record.note } : {}),
    ...(typeof record.local_dns_record_enabled === 'boolean' ? { local_dns_record_enabled: record.local_dns_record_enabled } : {}),
    ...(typeof record.local_dns_record === 'string' ? { local_dns_record: record.local_dns_record } : {}),
  };
}

function stateSnapshot(record: InternalUserRecord | undefined): Record<string, unknown> | null {
  if (!record) return null;
  return {
    id: record._id.toLowerCase(),
    mac: record.mac.toLowerCase(),
    use_fixedip: record.use_fixedip === true,
    fixed_ip: typeof record.fixed_ip === 'string' ? record.fixed_ip : '',
    network_id: typeof record.network_id === 'string' ? record.network_id : '',
  };
}

function requireInternalEnabled(selected: Selection): void {
  if (!internalApiEnabled(selected.profile)) {
    throw new ToolError('INTERNAL_API_DISABLED',
      `The internal API is an unofficial controller surface and stays off by default. ${internalOptInHelp}`);
  }
}

function requireInternalWritePolicy(selected: Selection, grants: string[]): void {
  requireInternalEnabled(selected);
  if (!internalWriteAllowed(selected.profile, grants)) {
    throw new ToolError('WRITE_DENIED',
      `Internal writes are refused by UNIFI_AXI_READ_ONLY, by internalApi.allowWrites: false or writes.allowWrites: false, by an operations list without ${grants.join(', ')}, or in hosted execution without internalApi.allowWrites: true and an internalApi.operations list.`);
  }
}

interface InternalContext {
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

async function internalContext(profiles: Profiles, explicit: string | undefined, redactor: Redactor): Promise<InternalContext> {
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

interface ResolvedSite {
  id: string;
  internalReference: string;
}

async function resolveInternalSite(ctx: InternalContext, explicitSite?: string): Promise<ResolvedSite> {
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

async function fetchUsers(ctx: InternalContext, siteReference: string): Promise<InternalUserRecord[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, '/rest/user', undefined, ctx.peer);
  return validateRestUserResponse(ctx.version, payload, ctx.redactor);
}

async function fetchNetworks(ctx: InternalContext, siteReference: string): Promise<InternalNetworkRecord[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, '/rest/networkconf', undefined, ctx.peer);
  return validateRestNetworkConfResponse(ctx.version, payload, ctx.redactor);
}

async function fetchUserById(ctx: InternalContext, siteReference: string, userId: string): Promise<InternalUserRecord | undefined> {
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

function normalizeMac(value: string, flagName: string): string {
  if (!macPattern.test(value)) {
    throw new ToolError('INVALID_ARGUMENT', `Invalid ${flagName}: expected a colon-separated MAC address (aa:bb:cc:dd:ee:ff).`);
  }
  return value.toLowerCase();
}

function normalizeUserId(value: string): string {
  if (!objectIdPattern.test(value)) {
    throw new ToolError('INVALID_ARGUMENT', 'Invalid --user-id: expected a 24-character hexadecimal UniFi user ID.');
  }
  return value.toLowerCase();
}

export async function readInternalOperation(
  profiles: Profiles,
  explicit: string | undefined,
  redactor: Redactor,
  operation: InternalOperation,
  values: Record<string, string>,
  showAll: boolean,
) {
  const ctx = await internalContext(profiles, explicit, redactor);
  const site = await resolveInternalSite(ctx, values.site);

  if (operation.id === 'INT-001') {
    const macFilter = values.mac ? normalizeMac(values.mac, '--mac') : undefined;
    const networkFilter = values['network-id'];
    if (networkFilter !== undefined && !networkIdPattern.test(networkFilter)) {
      throw new ToolError('INVALID_ARGUMENT', 'Invalid --network-id.');
    }
    const users = await fetchUsers(ctx, site.internalReference);
    let filtered = showAll ? users : users.filter(user => user.use_fixedip === true);
    if (macFilter) filtered = filtered.filter(user => user.mac.toLowerCase() === macFilter);
    if (networkFilter) filtered = filtered.filter(user => user.network_id === networkFilter);
    const reservations = filtered.map(toReservationView).sort((a, b) => a.mac.localeCompare(b.mac));
    return {
      apiSurface: 'internal' as const,
      unofficial: true,
      api: ctx.api,
      selectedSite: site.id,
      siteReference: site.internalReference,
      reservations,
      count: reservations.length,
    };
  }

  if (operation.id === 'INT-002') {
    if (!values['user-id'] && !values.mac) {
      throw new ToolError('INVALID_ARGUMENT', 'client reservation show requires --user-id <id> or --mac <aa:bb:cc:dd:ee:ff>.');
    }
    const userId = values['user-id'] ? normalizeUserId(values['user-id']) : undefined;
    const mac = values.mac ? normalizeMac(values.mac, '--mac') : undefined;
    let found: InternalUserRecord | undefined;
    if (userId) {
      found = await fetchUserById(ctx, site.internalReference, userId);
      if (found && mac && found.mac.toLowerCase() !== mac) {
        throw new ToolError('NOT_FOUND', 'No client reservation matches both --user-id and --mac.');
      }
    } else if (mac) {
      const users = await fetchUsers(ctx, site.internalReference);
      found = users.find(user => user.mac.toLowerCase() === mac);
    }
    if (!found) {
      throw new ToolError('NOT_FOUND', 'Client reservation not found.');
    }
    return {
      apiSurface: 'internal' as const,
      unofficial: true,
      api: ctx.api,
      selectedSite: site.id,
      siteReference: site.internalReference,
      reservation: toReservationView(found),
    };
  }

  throw new ToolError('NOT_IMPLEMENTED', `Unsupported internal read operation: ${operation.id}`);
}

interface ParsedSetBody {
  mac: string;
  fixed_ip: string;
  network_id: string;
}

async function readSetBody(bundle: InternalSchemaBundle, filePath: string | undefined): Promise<ParsedSetBody> {
  if (!filePath) throw new ToolError('INVALID_ARGUMENT', 'client reservation set requires --body-file <path>.');
  let text: string;
  try {
    text = await new PrivateFiles().read(filePath, true);
  } catch (error) {
    if (error instanceof ToolError) throw error;
    throw new ToolError('INVALID_ARGUMENT', 'Unable to read the request body file. Check that the file exists and is readable.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new ToolError('INVALID_ARGUMENT', 'Request body file must contain valid JSON.');
  }
  const errors = validateAgainstSchema(bundle, bundle.schemas.setClientReservationRequest!, parsed);
  if (errors.length > 0) {
    throw new ToolError('INVALID_ARGUMENT', `Request body does not match pinned internal schema: ${errors[0]}`);
  }
  const body = parsed as ParsedSetBody;
  validateIpv4Host(body.fixed_ip);
  return {
    mac: body.mac.toLowerCase(),
    fixed_ip: body.fixed_ip,
    network_id: body.network_id,
  };
}

interface InternalCandidate {
  operation: InternalOperation;
  method: 'PUT';
  subpath: string;
  fullPath: string;
  site: ResolvedSite;
  target: string;
  wireBody: Record<string, unknown>;
  projection: Record<string, unknown>;
  grants: string[];
  binding: string;
  existing: InternalUserRecord;
}

function buildSetRequest(
  ctx: InternalContext,
  operation: InternalOperation,
  site: ResolvedSite,
  input: ParsedSetBody,
  target: string,
) {
  const grants = [operation.operationName];
  const method = 'PUT' as const;
  const subpath = `/rest/user/${target}`;
  const wireBody: Record<string, unknown> = {
    _id: target,
    use_fixedip: true,
    fixed_ip: input.fixed_ip,
    network_id: input.network_id,
  };
  validateWireBody(ctx.bundle, 'setClientReservationWire', wireBody);
  const projection: Record<string, unknown> = {
    mac: input.mac,
    use_fixedip: true,
    fixed_ip: input.fixed_ip,
    network_id: input.network_id,
  };
  const fullPath = `/proxy/network/api/s/${encodeURIComponent(site.internalReference)}${subpath}`;
  const binding = digest({
    apiSurface: 'internal',
    identity: ctx.identity,
    method,
    path: fullPath,
    site: site.id,
    siteReference: site.internalReference,
    targets: [target],
    body: wireBody,
    grants,
  });
  return { method, subpath, fullPath, wireBody, projection, grants, binding };
}

function buildClearRequest(
  ctx: InternalContext,
  operation: InternalOperation,
  site: ResolvedSite,
  target: string,
  mac: string,
) {
  const grants = [operation.operationName];
  const method = 'PUT' as const;
  const subpath = `/rest/user/${target}`;
  const wireBody: Record<string, unknown> = {
    _id: target,
    use_fixedip: false,
  };
  validateWireBody(ctx.bundle, 'clearClientReservationWire', wireBody);
  const projection: Record<string, unknown> = {
    mac,
    use_fixedip: false,
  };
  const fullPath = `/proxy/network/api/s/${encodeURIComponent(site.internalReference)}${subpath}`;
  const binding = digest({
    apiSurface: 'internal',
    identity: ctx.identity,
    method,
    path: fullPath,
    site: site.id,
    siteReference: site.internalReference,
    targets: [target],
    body: wireBody,
    grants,
  });
  return { method, subpath, fullPath, wireBody, projection, grants, binding };
}

async function buildInternalCandidate(
  ctx: InternalContext,
  operation: InternalOperation,
  values: Record<string, string>,
): Promise<InternalCandidate> {
  const site = await resolveInternalSite(ctx, values.site);

  if (operation.id === 'INT-003') {
    const input = await readSetBody(ctx.bundle, values['body-file']);
    const users = await fetchUsers(ctx, site.internalReference);
    const existing = users.find(user => user.mac.toLowerCase() === input.mac);
    if (!existing) {
      throw new ToolError('NOT_FOUND', `Unknown client: no client with MAC ${input.mac} exists on this site.`);
    }
    const networks = await fetchNetworks(ctx, site.internalReference);
    const network = networks.find(row => row._id.toLowerCase() === input.network_id.toLowerCase());
    if (!network) {
      throw new ToolError('NOT_FOUND', `Unknown network: network_id ${input.network_id} was not found on this site.`);
    }
    validateIpInNetwork(input.fixed_ip, network, ctx.redactor);
    const conflict = users.find(user =>
      user._id.toLowerCase() !== existing._id.toLowerCase()
      && user.use_fixedip === true
      && user.fixed_ip === input.fixed_ip
      && (!user.network_id || user.network_id.toLowerCase() === input.network_id.toLowerCase()));
    if (conflict) {
      throw new ToolError('RESERVATION_CONFLICT',
        `Address ${input.fixed_ip} is already reserved for another client (${conflict.mac.toLowerCase()}).`);
    }
    const target = existing._id.toLowerCase();
    return {
      operation,
      site,
      target,
      existing,
      ...buildSetRequest(ctx, operation, site, input, target),
    };
  }

  if (operation.id === 'INT-004') {
    if (!values['user-id'] && !values.mac) {
      throw new ToolError('INVALID_ARGUMENT', 'client reservation clear requires --user-id <id> or --mac <aa:bb:cc:dd:ee:ff>.');
    }
    const userId = values['user-id'] ? normalizeUserId(values['user-id']) : undefined;
    const mac = values.mac ? normalizeMac(values.mac, '--mac') : undefined;
    let existing: InternalUserRecord | undefined;
    if (userId) {
      existing = await fetchUserById(ctx, site.internalReference, userId);
      if (existing && mac && existing.mac.toLowerCase() !== mac) {
        throw new ToolError('NOT_FOUND', 'No client reservation matches both --user-id and --mac.');
      }
    } else if (mac) {
      const users = await fetchUsers(ctx, site.internalReference);
      existing = users.find(user => user.mac.toLowerCase() === mac);
    }
    if (!existing) {
      throw new ToolError('NOT_FOUND', 'Unknown client: no matching client exists on this site.');
    }
    const target = existing._id.toLowerCase();
    return {
      operation,
      site,
      target,
      existing,
      ...buildClearRequest(ctx, operation, site, target, existing.mac.toLowerCase()),
    };
  }

  throw new ToolError('NOT_IMPLEMENTED', `Unsupported internal write operation: ${operation.id}`);
}

async function matchesPreviousRequest(
  ctx: InternalContext,
  operation: InternalOperation,
  values: Record<string, string>,
  previous: Intent,
): Promise<boolean> {
  if (previous.operation !== operation.id || previous.confirmation !== values.confirm || previous.identity !== ctx.identity || !previous.target) {
    return false;
  }
  const site = await resolveInternalSite(ctx, values.site);
  if (site.id !== previous.site) return false;

  if (operation.id === 'INT-003') {
    const input = await readSetBody(ctx.bundle, values['body-file']);
    const req = buildSetRequest(ctx, operation, site, input, previous.target);
    return previous.binding === req.binding && previous.bodyHash === digest(req.projection);
  }

  if (operation.id === 'INT-004') {
    if (!values['user-id'] && !values.mac) {
      throw new ToolError('INVALID_ARGUMENT', 'client reservation clear requires --user-id <id> or --mac <aa:bb:cc:dd:ee:ff>.');
    }
    const userId = values['user-id'] ? normalizeUserId(values['user-id']) : undefined;
    const mac = values.mac ? normalizeMac(values.mac, '--mac') : undefined;
    if (userId && userId !== previous.target) return false;
    if (mac) {
      const req = buildClearRequest(ctx, operation, site, previous.target, mac);
      return previous.binding === req.binding && previous.bodyHash === digest(req.projection);
    }
    const current = await fetchUserById(ctx, site.internalReference, previous.target);
    const req = buildClearRequest(ctx, operation, site, previous.target, current ? current.mac.toLowerCase() : '');
    if (previous.binding !== req.binding) return false;
    return current ? previous.bodyHash === digest(req.projection) : true;
  }

  return false;
}

function internalReceipt(record: Intent, requestId: string) {
  const { rejection, ...rest } = record;
  delete rest.ackDigest;
  return {
    apiSurface: 'internal' as const,
    unofficial: true,
    write: { requestId, ...rest },
    ...(record.outcome === 'unknown' ? { error: { code: 'OUTCOME_UNKNOWN', message: 'The request may have reached the controller. Never resend it.' } } : {}),
    ...(record.outcome === 'rejected' ? {
      error: { code: 'WRITE_REJECTED', message: rejectionMessage('controller', rejection?.status) },
      upstream: rejection,
    } : {}),
    help: record.outcome === 'rejected'
      ? ['Preview a corrected request, then execute it with a new request ID.']
      : [`unifi-axi write show --request-id ${requestId}`, `unifi-axi write reconcile --request-id ${requestId}`],
  };
}

function readBackProjection(record: InternalUserRecord, bodyKeys: string[]): Record<string, unknown> {
  const normalized: Record<string, unknown> = {
    mac: record.mac.toLowerCase(),
    use_fixedip: record.use_fixedip === true,
    fixed_ip: typeof record.fixed_ip === 'string' ? record.fixed_ip : '',
    network_id: typeof record.network_id === 'string' ? record.network_id : '',
  };
  return Object.fromEntries(bodyKeys.map(key => [key, normalized[key]]));
}

async function verifyInternalRecord(ctx: InternalContext, record: Intent): Promise<Intent['outcome']> {
  if (record.outcome === 'rejected' || record.outcome === 'no-op') return record.outcome;
  if (!record.target) return record.outcome;
  const site = await resolveInternalSite(ctx, record.site);
  const current = await fetchUserById(ctx, site.internalReference, record.target);
  if (!current) return record.outcome;
  if (record.operation === 'INT-004') {
    const cleared = current.use_fixedip !== true;
    return cleared && ['accepted', 'verified', 'no-op'].includes(record.outcome) ? 'verified' : record.outcome;
  }
  if (record.operation === 'INT-003') {
    const actualHash = digest(readBackProjection(current, record.bodyKeys));
    if (actualHash === record.bodyHash && ['accepted', 'verified'].includes(record.outcome)) {
      return 'verified';
    }
  }
  return record.outcome;
}

export async function writeInternalOperation(
  profiles: Profiles,
  explicit: string | undefined,
  redactor: Redactor,
  operation: InternalOperation,
  values: Record<string, string>,
  execute: boolean,
) {
  if (execute) {
    const selected = await profiles.select(explicit);
    requireInternalWritePolicy(selected, [operation.operationName]);
    if (!values.confirm || !values['request-id']) {
      throw new ToolError('INVALID_ARGUMENT', 'Execution requires --confirm and a stable --request-id.');
    }
  }

  const ctx = await internalContext(profiles, explicit, redactor);
  if (execute) requireInternalWritePolicy(ctx.selected, [operation.operationName]);
  const journal = execute ? new WriteJournal(profiles.path, ctx.selected.name, values['request-id']!) : undefined;
  const previous = await journal?.read();
  if (previous) {
    const matches = await matchesPreviousRequest(ctx, operation, values, previous);
    if (!matches) {
      throw new ToolError('WRITE_BINDING_MISMATCH', 'Request ID is bound to another request or identity.');
    }
    return inspectInternalWrite(profiles, explicit, redactor, values['request-id']!, true);
  }

  const candidate = await buildInternalCandidate(ctx, operation, values);
  const state = stateSnapshot(candidate.existing);
  const confirmation = digest({ binding: candidate.binding, state });

  if (!execute) {
    return {
      apiSurface: 'internal' as const,
      unofficial: true,
      preview: {
        outcome: 'preview',
        operation: operation.id,
        operationName: operation.operationName,
        grants: candidate.grants,
        method: candidate.method,
        origin: ctx.selected.profile.origin,
        path: candidate.fullPath,
        site: candidate.site.id,
        siteReference: candidate.site.internalReference,
        targets: [candidate.target],
        body: candidate.wireBody,
        currentState: state,
        confirmation,
        identity: ctx.identity,
        applicationVersion: ctx.api.applicationVersion,
      },
      help: ['Repeat the same request with --execute --confirm <confirmation> --request-id <stable-id>. Concurrent controller changes can occur after the final read.'],
    };
  }

  if (values.confirm !== confirmation) {
    throw new ToolError('CONFIRMATION_MISMATCH', 'Request, selected state or identity changed. Preview the request again.');
  }

  const record = await journal!.claim({
    binding: candidate.binding,
    identity: ctx.identity,
    confirmation,
    operation: operation.id as Intent['operation'],
    site: candidate.site.id,
    target: candidate.target,
    bodyHash: digest(candidate.projection),
    bodyKeys: Object.keys(candidate.projection).sort(),
  });

  try {
    if (operation.id === 'INT-004' && candidate.existing.use_fixedip !== true) {
      record.outcome = 'no-op';
      await journal!.save(record);
      return internalReceipt(record, values['request-id']!);
    }

    const beforeSend = async () => {
      const fresh = await internalContext(profiles, explicit, redactor);
      const updated = await buildInternalCandidate(fresh, operation, values);
      requireInternalWritePolicy(fresh.selected, updated.grants);
      const freshState = stateSnapshot(updated.existing);
      if (digest({ binding: updated.binding, state: freshState }) !== confirmation) {
        throw new ToolError('WRITE_DRIFT', 'Selected identity, input or state changed before dispatch.');
      }
      record.outcome = 'unknown';
      await journal!.save(record);
    };

    const response = await sendInternalMutation(
      ctx.selected.profile,
      ctx.secret,
      candidate.site.internalReference,
      candidate.subpath,
      {
        method: candidate.method,
        body: JSON.stringify(candidate.wireBody),
        status: 200,
        peer: ctx.peer,
        beforeSend,
      },
    );

    const rows = validateRestUserResponse(ctx.version, response, ctx.redactor);
    const returned = rows[0];
    if (!returned) {
      throw new ToolError('RESPONSE_INVALID', 'Internal mutation acknowledgement returned no user record.');
    }
    const returnedId = returned._id.toLowerCase();
    if (returnedId !== record.target) {
      throw new ToolError('RESPONSE_INVALID', 'Internal mutation acknowledgement does not match the selected user.');
    }

    record.outcome = 'accepted';
    await journal!.save(record);
    record.outcome = await verifyInternalRecord(ctx, record);
    await journal!.save(record);
  } catch (error) {
    if (record.outcome === 'not-sent') throw error;
    if (record.outcome === 'unknown' && error instanceof UpstreamError && error.upstream.status >= 400 && error.upstream.status < 500) {
      record.outcome = 'rejected';
      record.rejection = error.upstream;
      await journal!.save(record);
    }
    return {
      ...internalReceipt(record, values['request-id']!),
      ...(record.outcome === 'unknown' && error instanceof UpstreamError ? { upstream: error.upstream } : {}),
      ...(record.outcome === 'accepted' ? { verification: 'pending' } : {}),
    };
  }

  return internalReceipt(record, values['request-id']!);
}

export async function inspectInternalWrite(
  profiles: Profiles,
  explicit: string | undefined,
  redactor: Redactor,
  requestId: string,
  reconcile: boolean,
) {
  const ctx = await internalContext(profiles, explicit, redactor);
  const journal = new WriteJournal(profiles.path, ctx.selected.name, requestId);
  const record = await journal.read();
  if (!record) throw new ToolError('WRITE_NOT_FOUND', 'No ownership record exists for this request ID.');
  if (record.identity !== ctx.identity) throw new ToolError('WRITE_BINDING_MISMATCH', 'Stored request belongs to another identity context.');
  if (!reconcile) return internalReceipt(record, requestId);
  const outcome = await verifyInternalRecord(ctx, record);
  await journal.observe(outcome);
  return { ...internalReceipt({ ...record, outcome }, requestId), reconciliation: { outcome, readOnly: true } };
}
