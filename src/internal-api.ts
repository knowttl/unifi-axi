import { isIP } from 'node:net';
import type { InternalOperation } from './internal-catalogue.js';
import {
  cleanControllerText, fetchUserById, fetchUsers, getSchemaBundle, hideSecrets, internalContext, metaMsgDetail, normalizeMac, normalizeUserId,
  readBodyFile, requireInternalWritePolicy, resolveInternalSite, validateAgainstSchema, validateRestUserResponse,
  type ChangeKind, type InternalChange, type InternalContext, type InternalSchemaBundle, type InternalUserRecord, type ResolvedSite,
} from './internal-context.js';
import { internalSettingsKind, readInternalSettings } from './internal-settings.js';
import { Profiles } from './profiles.js';
import { ToolError, type Redactor } from './security.js';
import { internalPath, readInternalJson, sendInternalMutation, UpstreamError } from './transport.js';
import { digest, rejectionMessage, WriteJournal, type Intent } from './write-journal.js';

export { internalOptInHelp } from './internal-context.js';

const networkIdPattern = /^[A-Za-z0-9_-]{1,64}$/;
const cidrPattern = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/;
const dhcpAllowedPurposes = new Set(['corporate', 'guest']);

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

async function fetchNetworks(ctx: InternalContext, siteReference: string): Promise<InternalNetworkRecord[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, '/rest/networkconf', undefined, ctx.peer);
  return validateRestNetworkConfResponse(ctx.version, payload, ctx.redactor);
}

export async function readInternalOperation(
  profiles: Profiles,
  explicit: string | undefined,
  redactor: Redactor,
  operation: InternalOperation,
  values: Record<string, string>,
  switches: ReadonlySet<string>,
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
    let filtered = switches.has('all') ? users : users.filter(user => user.use_fixedip === true);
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

  return {
    apiSurface: 'internal' as const,
    unofficial: true,
    api: ctx.api,
    selectedSite: site.id,
    siteReference: site.internalReference,
    ...await readInternalSettings(ctx, operation, site, values, switches),
  };
}

interface ParsedSetBody {
  mac: string;
  fixed_ip: string;
  network_id: string;
}

async function readSetBody(bundle: InternalSchemaBundle, filePath: string | undefined): Promise<ParsedSetBody> {
  const parsed = await readBodyFile('client reservation set', filePath);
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
  const fullPath = internalPath(site.internalReference, 'v1', subpath);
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
  return { method, surface: 'v1' as const, subpath, body: wireBody, projection, grants, binding };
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
  const fullPath = internalPath(site.internalReference, 'v1', subpath);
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
  return { method, surface: 'v1' as const, subpath, body: wireBody, projection, grants, binding };
}

async function prepareReservation(
  ctx: InternalContext,
  operation: InternalOperation,
  site: ResolvedSite,
  values: Record<string, string>,
): Promise<InternalChange> {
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
    return { site, target, state: stateSnapshot(existing), noop: false, ...buildSetRequest(ctx, operation, site, input, target) };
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
      site,
      target,
      state: stateSnapshot(existing),
      noop: existing.use_fixedip !== true,
      ...buildClearRequest(ctx, operation, site, target, existing.mac.toLowerCase()),
    };
  }

  throw new ToolError('NOT_IMPLEMENTED', `Unsupported internal write operation: ${operation.id}`);
}

async function matchesReservation(
  ctx: InternalContext,
  operation: InternalOperation,
  site: ResolvedSite,
  values: Record<string, string>,
  previous: Intent,
): Promise<boolean> {
  if (!previous.target) return false;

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

function acknowledgeReservation(ctx: InternalContext, _operation: InternalOperation, response: unknown, record: Intent): string {
  const returned = validateRestUserResponse(ctx.version, response, ctx.redactor)[0];
  if (!returned) {
    throw new ToolError('RESPONSE_INVALID', 'Internal mutation acknowledgement returned no user record.');
  }
  if (returned._id.toLowerCase() !== record.target) {
    throw new ToolError('RESPONSE_INVALID', 'Internal mutation acknowledgement does not match the selected user.');
  }
  return record.target;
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

async function verifyReservation(ctx: InternalContext, siteReference: string, record: Intent): Promise<boolean> {
  const current = await fetchUserById(ctx, siteReference, record.target!);
  if (!current) return false;
  if (record.operation === 'INT-004') return current.use_fixedip !== true;
  return digest(readBackProjection(current, record.bodyKeys)) === record.bodyHash;
}

const reservationKind: ChangeKind = {
  prepare: prepareReservation,
  matches: matchesReservation,
  acknowledge: acknowledgeReservation,
  verify: verifyReservation,
};

function changeKind(operationId: string): ChangeKind {
  return operationId === 'INT-003' || operationId === 'INT-004' ? reservationKind : internalSettingsKind;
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

async function verifyInternalRecord(ctx: InternalContext, record: Intent): Promise<Intent['outcome']> {
  if (record.outcome !== 'accepted' && record.outcome !== 'verified') return record.outcome;
  const site = await resolveInternalSite(ctx, record.site);
  return await changeKind(record.operation).verify(ctx, site.internalReference, record) ? 'verified' : record.outcome;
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

  const kind = changeKind(operation.id);
  const ctx = await internalContext(profiles, explicit, redactor);
  if (execute) requireInternalWritePolicy(ctx.selected, [operation.operationName]);
  const journal = execute ? new WriteJournal(profiles.path, ctx.selected.name, values['request-id']!) : undefined;
  const previous = await journal?.read();
  if (previous) {
    const sameOwner = previous.operation === operation.id && previous.confirmation === values.confirm && previous.identity === ctx.identity;
    const site = sameOwner ? await resolveInternalSite(ctx, values.site) : undefined;
    if (!site || site.id !== previous.site || !await kind.matches(ctx, operation, site, values, previous)) {
      throw new ToolError('WRITE_BINDING_MISMATCH', 'Request ID is bound to another request or identity.');
    }
    return inspectInternalWrite(profiles, explicit, redactor, values['request-id']!, true);
  }

  const candidate = await kind.prepare(ctx, operation, await resolveInternalSite(ctx, values.site), values);
  const confirmation = digest({ binding: candidate.binding, state: candidate.state });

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
        path: internalPath(candidate.site.internalReference, candidate.surface, candidate.subpath),
        site: candidate.site.id,
        siteReference: candidate.site.internalReference,
        targets: candidate.target === null ? [] : [candidate.target],
        body: hideSecrets(candidate.body ?? null),
        currentState: hideSecrets(candidate.state),
        ...(candidate.noop ? { noChange: true } : {}),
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
    operation: operation.id,
    site: candidate.site.id,
    target: candidate.target,
    bodyHash: digest(candidate.projection),
    bodyKeys: Object.keys(candidate.projection).sort(),
    ...(candidate.switchPort ? { switchPort: candidate.switchPort } : {}),
  });

  let reply: Record<string, unknown> = {};
  try {
    if (candidate.noop) {
      record.outcome = 'no-op';
      await journal!.save(record);
      return internalReceipt(record, values['request-id']!);
    }

    const beforeSend = async () => {
      const fresh = await internalContext(profiles, explicit, redactor);
      const updated = await kind.prepare(fresh, operation, await resolveInternalSite(fresh, values.site), values);
      requireInternalWritePolicy(fresh.selected, updated.grants);
      if (digest({ binding: updated.binding, state: updated.state }) !== confirmation) {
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
        body: candidate.upload?.data ?? (candidate.body === undefined ? undefined : JSON.stringify(candidate.body)),
        // A backup upload and the restore it starts take longer than a settings write.
        ...(candidate.upload ? { contentType: candidate.upload.contentType, timeoutMs: 120_000 } : {}),
        // The v2 surface answers 201 or 204 and may send no body.
        status: candidate.surface === 'v2' ? [200, 201, 204] : 200,
        allowEmpty: candidate.surface === 'v2',
        peer: ctx.peer,
        beforeSend,
      },
      candidate.surface,
    );

    record.target = kind.acknowledge(ctx, operation, response, record);
    reply = kind.result?.(operation, response) ?? {};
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
      ...reply,
      ...(record.outcome === 'unknown' && error instanceof UpstreamError ? { upstream: error.upstream } : {}),
      ...(record.outcome === 'accepted' ? { verification: 'pending' } : {}),
    };
  }

  return { ...internalReceipt(record, values['request-id']!), ...reply };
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
