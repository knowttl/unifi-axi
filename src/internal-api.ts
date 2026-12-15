import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { application, sites } from './application.js';
import { internalVersions, type InternalOperation } from './internal-catalogue.js';
import internalSchema11161 from './internal-schemas-11.1.61.json' with { type: 'json' };
import { PrivateFiles } from './private-file.js';
import { internalApiEnabled, internalWriteAllowed, Profiles, type Selection } from './profiles.js';
import { ToolError, type Redactor } from './security.js';
import { readInternalJson, sendInternalMutation, UpstreamError, type PeerIdentity } from './transport.js';
import { digest, WriteJournal, type Intent } from './write-journal.js';

const macPattern = /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/;
const objectIdPattern = /^[a-fA-F0-9]{24}$/;
const networkIdPattern = /^[A-Za-z0-9_-]{1,64}$/;

interface SchemaProperty {
  type?: string;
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
  site_id?: string;
  name?: string;
  hostname?: string;
  note?: string;
  use_fixedip?: boolean;
  fixed_ip?: string;
  network_id?: string;
  local_dns_record_enabled?: boolean;
  local_dns_record?: string;
  blocked?: boolean;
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

function getSchemaBundle(version: string): { bundle: InternalSchemaBundle; schemaHash: string } {
  const bundle = schemaBundles[version];
  const schemaHash = schemaHashes[version];
  if (!bundle || !schemaHash || !internalVersions.includes(version as typeof internalVersions[number])) {
    throw new ToolError('UNVERIFIED_API_VERSION',
      `Internal API operations require a verified, schema-pinned Network application version (${internalVersions.join(', ')}). Observed: ${version}.`);
  }
  return { bundle, schemaHash };
}

function validateRestUserResponse(version: string, payload: unknown): InternalUserRecord[] {
  const { bundle } = getSchemaBundle(version);
  const errors = validateAgainstSchema(bundle, bundle.schemas.restUserResponse!, payload);
  if (errors.length > 0) {
    throw new ToolError('RESPONSE_INVALID', `Internal API response does not match pinned ${version} schema: ${errors[0]}`);
  }
  return (payload as { data: InternalUserRecord[] }).data;
}

function toReservationView(record: InternalUserRecord): ReservationView {
  return {
    id: record._id.toLowerCase(),
    mac: record.mac.toLowerCase(),
    use_fixedip: record.use_fixedip === true,
    fixed_ip: record.use_fixedip === true && typeof record.fixed_ip === 'string' && record.fixed_ip ? record.fixed_ip : null,
    network_id: record.use_fixedip === true && typeof record.network_id === 'string' && record.network_id ? record.network_id : null,
    ...(record.name !== undefined ? { name: record.name } : {}),
    ...(record.hostname !== undefined ? { hostname: record.hostname } : {}),
    ...(record.note !== undefined ? { note: record.note } : {}),
    ...(record.local_dns_record_enabled !== undefined ? { local_dns_record_enabled: record.local_dns_record_enabled } : {}),
    ...(record.local_dns_record !== undefined ? { local_dns_record: record.local_dns_record } : {}),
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
    ...(record.name !== undefined ? { name: record.name } : {}),
    ...(record.note !== undefined ? { note: record.note } : {}),
    ...(record.local_dns_record_enabled !== undefined ? { local_dns_record_enabled: record.local_dns_record_enabled } : {}),
    ...(record.local_dns_record !== undefined ? { local_dns_record: record.local_dns_record } : {}),
  };
}

function requireInternalEnabled(selected: Selection): void {
  if (!internalApiEnabled(selected.profile)) {
    throw new ToolError('INTERNAL_API_DISABLED',
      'Internal API access is disabled by default. Set internalApi.enabled: true in the selected profile to opt in.');
  }
}

function requireInternalWritePolicy(selected: Selection, grants: string[]): void {
  requireInternalEnabled(selected);
  if (!internalWriteAllowed(selected.profile, grants)) {
    throw new ToolError('WRITE_DENIED',
      `Internal API write execution requires internalApi.enabled, internalApi.allowWrites, and exact grants: ${grants.join(', ')}; UNIFI_AXI_READ_ONLY overrides take precedence.`);
  }
}

interface InternalContext {
  selected: Selection;
  secret: string;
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
  return { selected, secret, peer, api, version: api.applicationVersion, bundle, schemaHash, identity };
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
    return { id: match.id.toLowerCase(), internalReference: match.internalReference };
  }
  if (listing.sites.length === 0) throw new ToolError('SITE_REQUIRED', 'No local sites are available.');
  if (listing.sites.length > 1) throw new ToolError('SITE_AMBIGUOUS', 'Multiple sites are available. Select one with --site <site-id>.');
  return { id: listing.sites[0]!.id.toLowerCase(), internalReference: listing.sites[0]!.internalReference };
}

async function fetchUsers(ctx: InternalContext, siteReference: string): Promise<InternalUserRecord[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, '/rest/user', undefined, ctx.peer);
  return validateRestUserResponse(ctx.version, payload);
}

async function fetchUserById(ctx: InternalContext, siteReference: string, userId: string): Promise<InternalUserRecord | undefined> {
  try {
    const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, `/rest/user/${encodeURIComponent(userId)}`, undefined, ctx.peer);
    const records = validateRestUserResponse(ctx.version, payload);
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
  name?: string;
  note?: string;
  local_dns_record_enabled?: boolean;
  local_dns_record?: string;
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
  if (body.local_dns_record_enabled === true && (!body.local_dns_record || !body.local_dns_record.trim())) {
    throw new ToolError('INVALID_ARGUMENT', 'local_dns_record is required when local_dns_record_enabled is true.');
  }
  return {
    ...body,
    mac: body.mac.toLowerCase(),
  };
}

interface InternalCandidate {
  operation: InternalOperation;
  method: 'PUT' | 'POST';
  subpath: string;
  fullPath: string;
  site: ResolvedSite;
  target: string | null;
  wireBody: Record<string, unknown>;
  projection: Record<string, unknown>;
  grants: string[];
  binding: string;
  existing: InternalUserRecord | undefined;
}

function reservationSetCandidate(
  ctx: InternalContext,
  operation: InternalOperation,
  site: ResolvedSite,
  input: ParsedSetBody,
  target: string | null,
  existing?: InternalUserRecord,
): InternalCandidate {
  const grants = [operation.operationName];
  const method: 'PUT' | 'POST' = target ? 'PUT' : 'POST';
  const subpath = target ? `/rest/user/${target}` : '/rest/user';
  const optionalFields: Record<string, unknown> = {
    ...(input.name !== undefined ? { name: input.name } : {}),
    ...(input.note !== undefined ? { note: input.note } : {}),
    ...(input.local_dns_record_enabled !== undefined ? { local_dns_record_enabled: input.local_dns_record_enabled } : {}),
    ...(input.local_dns_record !== undefined ? { local_dns_record: input.local_dns_record } : {}),
  };
  const wireBody: Record<string, unknown> = {
    ...(target ? {} : { mac: input.mac }),
    use_fixedip: true,
    fixed_ip: input.fixed_ip,
    network_id: input.network_id,
    ...optionalFields,
  };
  const projection: Record<string, unknown> = {
    mac: input.mac,
    use_fixedip: true,
    fixed_ip: input.fixed_ip,
    network_id: input.network_id,
    ...optionalFields,
  };
  const fullPath = `/proxy/network/api/s/${encodeURIComponent(site.internalReference)}${subpath}`;
  const binding = digest({
    apiSurface: 'internal',
    identity: ctx.identity,
    method,
    path: fullPath,
    site: site.id,
    siteReference: site.internalReference,
    targets: target ? [target] : [],
    body: wireBody,
    grants,
  });
  return { operation, method, subpath, fullPath, site, target, wireBody, projection, grants, binding, existing };
}

async function buildInternalCandidate(
  ctx: InternalContext,
  operation: InternalOperation,
  values: Record<string, string>,
): Promise<InternalCandidate> {
  const site = await resolveInternalSite(ctx, values.site);
  const grants = [operation.operationName];

  if (operation.id === 'INT-003') {
    const input = await readSetBody(ctx.bundle, values['body-file']);
    const users = await fetchUsers(ctx, site.internalReference);
    const existing = users.find(user => user.mac.toLowerCase() === input.mac);
    return reservationSetCandidate(ctx, operation, site, input, existing?._id.toLowerCase() ?? null, existing);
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
    const target = existing ? existing._id.toLowerCase() : (userId ?? null);
    const method = 'PUT' as const;
    const subpath = target ? `/rest/user/${target}` : '/rest/user';
    const wireBody: Record<string, unknown> = {
      use_fixedip: false,
      fixed_ip: '',
      network_id: '',
    };
    const projection: Record<string, unknown> = {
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
      targets: target ? [target] : [],
      body: wireBody,
      grants,
    });
    return { operation, method, subpath, fullPath, site, target, wireBody, projection, grants, binding, existing };
  }

  throw new ToolError('NOT_IMPLEMENTED', `Unsupported internal write operation: ${operation.id}`);
}

function internalReceipt(record: Intent, requestId: string) {
  const { rejection, ...rest } = record;
  delete rest.ackDigest;
  return {
    apiSurface: 'internal' as const,
    write: { requestId, ...rest },
    ...(record.outcome === 'unknown' ? { error: { code: 'OUTCOME_UNKNOWN', message: 'The request may have reached the controller. Never resend it.' } } : {}),
    ...(record.outcome === 'rejected' ? {
      error: { code: 'WRITE_REJECTED', message: 'The controller refused this request. This request ID is final; preview a corrected request with a new ID.' },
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
    ...(record.name !== undefined ? { name: record.name } : {}),
    ...(record.note !== undefined ? { note: record.note } : {}),
    ...(record.local_dns_record_enabled !== undefined ? { local_dns_record_enabled: record.local_dns_record_enabled } : {}),
    ...(record.local_dns_record !== undefined ? { local_dns_record: record.local_dns_record } : {}),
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
    const cleared = current.use_fixedip !== true && (!current.fixed_ip || current.fixed_ip === '');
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
    if (process.env.UNIFI_AXI_HOSTED === '1') {
      throw new ToolError('HOSTED_DENIED', 'Internal API writes are unavailable in hosted execution.');
    }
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
    let matches = previous.operation === operation.id && previous.confirmation === values.confirm && previous.identity === ctx.identity;
    if (matches && operation.id === 'INT-003') {
      const site = await resolveInternalSite(ctx, values.site);
      const input = await readSetBody(ctx.bundle, values['body-file']);
      const create = reservationSetCandidate(ctx, operation, site, input, null);
      matches = previous.bodyHash === digest(create.projection) && (
        previous.binding === create.binding ||
        (previous.target !== null && previous.binding === reservationSetCandidate(ctx, operation, site, input, previous.target).binding)
      );
    } else if (matches) {
      matches = previous.binding === (await buildInternalCandidate(ctx, operation, values)).binding;
    }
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
        targets: candidate.target ? [candidate.target] : [],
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
    if (operation.id === 'INT-004' && (!candidate.existing || candidate.existing.use_fixedip !== true)) {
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

    const rows = validateRestUserResponse(ctx.version, response);
    const returned = rows[0];
    if (!returned) {
      throw new ToolError('RESPONSE_INVALID', 'Internal mutation acknowledgement returned no user record.');
    }
    const returnedId = returned._id.toLowerCase();
    if (candidate.method === 'POST') {
      record.target = returnedId;
    } else if (record.target && returnedId !== record.target) {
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
