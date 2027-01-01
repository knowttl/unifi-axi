import { isIP } from 'node:net';
import { internalCatalogue, type InternalOperation } from './internal-catalogue.js';
import {
  fetchUserById, fetchUsers, hideSecrets, normalizeMac, validateRestUserResponse,
  type ChangeKind, type InternalChange, type InternalContext, type InternalUserRecord, type ResolvedSite,
} from './internal-context.js';
import {
  bodyChanges, changesNothing, invalid, list, mismatch, objectIdPattern, pick, recordId, same, settingsHash, settingsSchema, systemHash, validated,
  type Planned, type Row,
} from './internal-shared.js';
import { systemHandlers } from './internal-system.js';
import { ToolError } from './security.js';
import { readInternalJson, type InternalSurface } from './transport.js';
import { digest, type Intent } from './write-journal.js';

export { settingsSchema };

interface DeviceRecord {
  _id: string;
  mac: string;
  name?: string | null;
  port_table?: (Row & { port_idx: number })[];
  port_overrides?: (Row & { port_idx: number })[];
}

// Reports a broken rule with the fields it reads, so that a change answers only for the rules it touches.
type Report = (fields: string[], message: string) => void;

function ports(value: unknown, field: string, report: Report, key = field): void {
  const valid = typeof value === 'string' && value.split(',').every(range => {
    const match = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(range);
    const low = Number(match?.[1]), high = Number(match?.[2] ?? match?.[1]);
    return match !== null && low >= 1 && high <= 65535 && low <= high;
  });
  if (!valid) report([key], `${field} must be ports or low-high ranges from 1 to 65535, separated by commas.`);
}

// The address family of a well-formed CIDR subnet, or 0.
function cidrFamily(value: string): number {
  const [address = '', prefix = '', ...extra] = value.split('/');
  const family = address.includes('%') ? 0 : isIP(address);
  return !extra.length && /^\d{1,3}$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128) ? family : 0;
}

interface Resource {
  label: string;
  surface: InternalSurface;
  path: string;
  schema: string;
  nameKey: string;
  defaults: Row;
  // Fills the fields the controller stores on every entry of a supplied nested value.
  normalize: (changes: Row) => Row;
  // The controller may leave a field that holds its default out of a stored record.
  omitsDefaults?: boolean;
  // Narrows a collection that also holds records of other kinds.
  keep?: (record: Row) => boolean;
  // Fields that a record keeps for life.
  fixed?: string[];
  check: (record: Row, report: Report) => void;
}

const natFilter = (filter: unknown): Row => ({ invert_address: false, invert_port: false, firewall_group_ids: [], ...filter as Row });
const withPorts = (entries: unknown) => Array.isArray(entries) ? entries.map(entry => ({ ports: [], port_ranges: [], ...entry as Row })) : entries;
const selectorsByTarget: Record<string, string[]> = {
  DOMAIN: ['domains'], IP: ['ip_addresses', 'ip_ranges'], REGION: ['regions'], INTERNET: [],
};

function checkStaticRoute(route: Row, report: Report): void {
  if (!cidrFamily(String(route['static-route_network'] ?? ''))) report(['static-route_network'], 'static-route_network must be a CIDR subnet.');
  const type = route['static-route_type'];
  if (type === 'nexthop-route' && !isIP(String(route['static-route_nexthop'] ?? ''))) {
    report(['static-route_type', 'static-route_nexthop'], 'nexthop-route needs a static-route_nexthop IP address.');
  }
  if (type === 'interface-route' && !route['static-route_interface']) {
    report(['static-route_type', 'static-route_interface'], 'interface-route needs static-route_interface.');
  }
}

function checkTrafficRoute(route: Row, report: Report): void {
  const allowed = selectorsByTarget[String(route.matching_target)] ?? [];
  for (const selector of ['domains', 'ip_addresses', 'ip_ranges', 'regions']) {
    if (!allowed.includes(selector) && list(route[selector]).length) {
      report(['matching_target', selector], `matching_target ${String(route.matching_target)} does not accept ${selector}.`);
    }
  }
  if (allowed.length && !allowed.some(selector => list(route[selector]).length)) {
    report(['matching_target', ...allowed], `matching_target ${String(route.matching_target)} needs ${allowed.join(' or ')}.`);
  }
  for (const entry of list(route.ip_addresses)) {
    const address = String(entry?.ip_or_subnet);
    const family = address.includes('/') ? cidrFamily(address) : isIP(address);
    if (!family || entry?.ip_version !== `v${family}`) {
      report(['ip_addresses'], 'Each ip_addresses entry needs a valid address or subnet and a matching ip_version (v4 or v6).');
    }
  }
  for (const entry of list(route.ip_ranges)) {
    if (entry?.ip_version !== `v${isIP(String(entry?.ip_start))}` || entry?.ip_version !== `v${isIP(String(entry?.ip_stop))}`) {
      report(['ip_ranges'], 'Each ip_ranges entry needs valid addresses and a matching ip_version (v4 or v6).');
    }
  }
  const targets = list(route.target_devices);
  if (!targets.length) report(['target_devices'], 'target_devices must name at least one client, network or ALL_CLIENTS.');
  for (const target of targets) {
    const needs = target?.type === 'CLIENT' ? 'client_mac' : target?.type === 'NETWORK' ? 'network_id' : undefined;
    const keys = Object.keys(target ?? {}).length;
    if (needs ? !target[needs] || keys !== 2 : targets.length !== 1 || keys !== 1) {
      report(['target_devices'], 'CLIENT targets need only client_mac, NETWORK targets need only network_id, and ALL_CLIENTS must be alone.');
    }
  }
}

function checkNatRule(rule: Row, report: Report): void {
  const required = { DNAT: ['in_interface', 'ip_address'], SNAT: ['out_interface', 'ip_address'], MASQUERADE: ['out_interface'] }[String(rule.type)] ?? [];
  for (const key of required) if (!rule[key]) report(['type', key], `A ${String(rule.type)} rule needs ${key}.`);
  for (const key of ['ip_address', 'port']) {
    if (rule.type === 'MASQUERADE' && rule[key]) report(['type', key], 'A MASQUERADE rule takes no ip_address or port.');
  }
  if (rule.type === 'DNAT' && ((rule.destination_filter as Row | undefined)?.filter_type ?? 'NONE') === 'NONE') {
    report(['type', 'destination_filter'], 'A DNAT rule needs a destination_filter other than NONE.');
  }
  if (rule.port !== undefined) ports(rule.port, 'port', report);
  for (const side of ['source_filter', 'destination_filter']) {
    const filter = rule[side] as Row | undefined;
    if (!filter) continue;
    const selectors = { ADDRESS_AND_PORT: ['address', 'port'], FIREWALL_GROUPS: ['firewall_group_ids'], NETWORK_CONF: ['network_conf_id'] }[String(filter.filter_type)] ?? [];
    const set = ['address', 'port', 'firewall_group_ids', 'network_conf_id'].filter(key => Array.isArray(filter[key]) ? list(filter[key]).length : filter[key]);
    if (selectors.length && !selectors.some(key => set.includes(key))) report([side], `${side} needs ${selectors.join(' or ')}.`);
    const extra = set.find(key => !selectors.includes(key));
    if (extra) report([side], `${side}.${extra} does not apply to filter_type ${String(filter.filter_type)}.`);
    if (filter.port !== undefined) ports(filter.port, `${side}.port`, report, side);
  }
}

const vpnTypes: Record<string, string[]> = {
  'remote-user-vpn': ['wireguard-server', 'openvpn-server', 'l2tp-server'],
  'vpn-client': ['wireguard-client', 'openvpn-client'],
  'site-vpn': ['ipsec-vpn', 'openvpn-vpn'],
};

function checkVpn(vpn: Row, report: Report): void {
  if (!vpnTypes[String(vpn.purpose)]?.includes(String(vpn.vpn_type))) {
    report(['purpose', 'vpn_type'], `purpose ${String(vpn.purpose)} needs vpn_type ${vpnTypes[String(vpn.purpose)]?.join(' or ') ?? '(unknown purpose)'}.`);
  }
  if (vpn.ip_subnet !== undefined && !cidrFamily(String(vpn.ip_subnet))) report(['ip_subnet'], 'ip_subnet must be a CIDR subnet.');
  for (const subnet of Array.isArray(vpn.remote_vpn_subnets) ? vpn.remote_vpn_subnets : []) {
    if (!cidrFamily(String(subnet))) report(['remote_vpn_subnets'], 'Each remote_vpn_subnets entry must be a CIDR subnet.');
  }
}

function checkWan(wan: Row, report: Report): void {
  const needs = { static: ['wan_ip', 'wan_netmask', 'wan_gateway'], pppoe: ['wan_username', 'x_wan_password'] }[String(wan.wan_type)] ?? [];
  for (const key of needs) if (!wan[key]) report(['wan_type', key], `wan_type ${String(wan.wan_type)} needs ${key}.`);
  if (wan.wan_load_balance_type === 'weighted' && !wan.wan_load_balance_weight) {
    report(['wan_load_balance_type', 'wan_load_balance_weight'], 'Weighted load balancing needs wan_load_balance_weight.');
  }
}

function checkRadius(profile: Row, report: Report): void {
  if (profile.use_usg_auth_server !== true && !list(profile.auth_servers).length) {
    report(['use_usg_auth_server', 'auth_servers'], 'A RADIUS profile needs auth_servers or use_usg_auth_server.');
  }
  if (profile.accounting_enabled === true && profile.use_usg_acct_server !== true && !list(profile.acct_servers).length) {
    report(['accounting_enabled', 'use_usg_acct_server', 'acct_servers'], 'accounting_enabled needs acct_servers or use_usg_acct_server.');
  }
}

function checkDhcpOption(option: Row, report: Report): void {
  if (option.type === 'integer' && !option.width) report(['type', 'width'], 'An integer option needs width.');
}

const purposes = (...names: string[]) => (record: Row) => names.includes(String(record.purpose));
const unchanged = (changes: Row) => changes;
const resources: Record<string, Resource> = {
  'port-profile': {
    label: 'port profile', surface: 'v1', path: '/rest/portconf', schema: 'portProfile', nameKey: 'name',
    defaults: {}, normalize: unchanged, check: () => {},
  },
  'static-route': {
    label: 'static route', surface: 'v1', path: '/rest/routing', schema: 'staticRoute', nameKey: 'name',
    defaults: { enabled: true, type: 'static-route' }, normalize: unchanged, check: checkStaticRoute,
  },
  'traffic-route': {
    label: 'traffic route', surface: 'v2', path: '/trafficroutes', schema: 'trafficRoute', nameKey: 'description',
    defaults: { enabled: true, kill_switch_enabled: false, next_hop: '', domains: [], ip_addresses: [], ip_ranges: [], regions: [] },
    normalize: changes => ({
      ...changes,
      ...(changes.domains ? { domains: withPorts(changes.domains) } : {}),
      ...(changes.ip_addresses ? { ip_addresses: withPorts(changes.ip_addresses) } : {}),
    }),
    omitsDefaults: true, fixed: ['matching_target'], check: checkTrafficRoute,
  },
  'port-forward': {
    label: 'port forward', surface: 'v1', path: '/rest/portforward', schema: 'portForward', nameKey: 'name',
    defaults: { enabled: true, proto: 'tcp_udp', pfwd_interface: 'wan', src: 'any', log: false }, normalize: unchanged,
    check: (rule, report) => { ports(rule.dst_port, 'dst_port', report); ports(rule.fwd_port, 'fwd_port', report); },
  },
  nat: {
    label: 'NAT rule', surface: 'v2', path: '/nat', schema: 'natRule', nameKey: 'description',
    defaults: {
      enabled: true, logging: false, exclude: false, pppoe_use_base_interface: false, protocol: 'all', ip_version: 'IPV4',
      source_filter: natFilter({ filter_type: 'NONE' }), destination_filter: natFilter({ filter_type: 'NONE' }),
    },
    normalize: changes => ({
      ...changes,
      ...(changes.source_filter ? { source_filter: natFilter(changes.source_filter) } : {}),
      ...(changes.destination_filter ? { destination_filter: natFilter(changes.destination_filter) } : {}),
    }),
    omitsDefaults: true, check: checkNatRule,
  },
  'ap-group': {
    label: 'access point group', surface: 'v2', path: '/apgroups', schema: 'apGroup', nameKey: 'name',
    defaults: { device_macs: [] }, omitsDefaults: true,
    normalize: changes => Array.isArray(changes.device_macs)
      ? { ...changes, device_macs: [...new Set(changes.device_macs.map(mac => String(mac).toLowerCase()))] } : changes,
    check: () => {},
  },
  'dhcp-option': {
    label: 'custom DHCP option', surface: 'v1', path: '/rest/dhcpoption', schema: 'dhcpOption', nameKey: 'name',
    defaults: { signed: false }, normalize: unchanged, omitsDefaults: true, check: checkDhcpOption,
  },
  'wan-config': {
    label: 'WAN connection', surface: 'v1', path: '/rest/networkconf', schema: 'wanConfig', nameKey: 'name',
    defaults: {}, normalize: unchanged, keep: purposes('wan'), check: checkWan,
  },
  'vpn-config': {
    label: 'VPN configuration', surface: 'v1', path: '/rest/networkconf', schema: 'vpnConfig', nameKey: 'name',
    defaults: { enabled: true }, normalize: unchanged, omitsDefaults: true,
    keep: purposes('remote-user-vpn', 'site-vpn', 'vpn-client'), fixed: ['purpose', 'vpn_type'], check: checkVpn,
  },
  'radius-config': {
    label: 'RADIUS profile', surface: 'v1', path: '/rest/radiusprofile', schema: 'radiusConfig', nameKey: 'name',
    defaults: {}, normalize: unchanged, check: checkRadius,
  },
  'radius-user': {
    label: 'RADIUS user', surface: 'v1', path: '/rest/account', schema: 'radiusUser', nameKey: 'name',
    defaults: {}, normalize: unchanged, check: () => {},
  },
};

// A stored record as it compares with a request, with the defaults the controller left out filled in.
const complete = (resource: Resource, record: Row): Row =>
  resource.omitsDefaults ? resource.normalize({ ...resource.defaults, ...record }) : record;

async function fetchRecords(ctx: InternalContext, siteReference: string, resource: Resource): Promise<(Row & { _id: string })[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, resource.path, undefined, ctx.peer, resource.surface);
  validated(ctx, resource.surface === 'v1' ? 'v1Response' : 'v2List', payload);
  return (resource.surface === 'v1' ? (payload as { data: Row[] }).data : payload) as (Row & { _id: string })[];
}

const findRecord = <T extends { _id: string }>(records: T[], id: string) => records.find(record => record._id.toLowerCase() === id);

function recordView(ctx: InternalContext, resource: Resource, record: Row & { _id: string }): Row {
  const fields = [...Object.keys(settingsSchema(ctx.version, resource.schema).properties!), 'is_predefined', 'setting_preference', 'attr_no_edit', 'attr_no_delete'];
  const view = { id: record._id.toLowerCase(), ...Object.fromEntries(fields.filter(key => record[key] !== undefined).map(key => [key, record[key]])) };
  return ctx.redactor.showsVendorSecrets ? view : hideSecrets(view) as Row;
}

function metadataView(user: InternalUserRecord): Row {
  const fields = ['name', 'hostname', 'note', 'oui', 'is_wired', 'is_guest', 'first_seen', 'last_seen', 'usergroup_id',
    'use_fixedip', 'fixed_ip', 'network_id', 'local_dns_record_enabled', 'local_dns_record'];
  return { id: user._id.toLowerCase(), mac: user.mac.toLowerCase(), blocked: user.blocked === true,
    ...Object.fromEntries(fields.filter(key => user[key] !== undefined && user[key] !== null).map(key => [key, user[key]])) };
}

async function knownUser(ctx: InternalContext, siteReference: string, mac: string): Promise<InternalUserRecord> {
  const user = (await fetchUsers(ctx, siteReference)).find(row => row.mac.toLowerCase() === mac);
  if (!user) throw new ToolError('NOT_FOUND', `Unknown client: no client with MAC ${mac} exists on this site.`);
  return user;
}

async function fetchDevice(ctx: InternalContext, siteReference: string, mac: string): Promise<DeviceRecord> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, `/stat/device/${mac}`, undefined, ctx.peer);
  validated(ctx, 'deviceResponse', payload);
  const device = (payload as { data: DeviceRecord[] }).data.find(row => row.mac.toLowerCase() === mac);
  if (!device) throw new ToolError('NOT_FOUND', `Unknown device: no device with MAC ${mac} exists on this site.`);
  return device;
}

export async function readInternalSettings(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite,
  values: Record<string, string>, switches: ReadonlySet<string>): Promise<Row> {
  const system = systemHandlers[operation.resource!];
  if (system) return system.read!(ctx, operation, site, values);
  if (operation.resource === 'client-metadata') {
    const mac = values.mac ? normalizeMac(values.mac, '--mac') : undefined;
    if (operation.action === 'show') return { client: metadataView(await knownUser(ctx, site.internalReference, mac!)) };
    const clients = (await fetchUsers(ctx, site.internalReference)).map(metadataView)
      .filter(client => (!mac || client.mac === mac) && (!switches.has('blocked') || client.blocked))
      .sort((a, b) => String(a.mac).localeCompare(String(b.mac)));
    return { clients, count: clients.length };
  }
  if (operation.resource === 'switch-port') {
    const device = await fetchDevice(ctx, site.internalReference, normalizeMac(values['device-mac']!, '--device-mac'));
    if (!device.port_table) throw new ToolError('NOT_FOUND', 'This device reports no switch ports.');
    const switchPorts = device.port_table.map(port => ({
      ...pick(port, ['port_idx', 'name', 'up', 'speed', 'full_duplex', 'poe_enable', 'poe_mode', 'portconf_id'].filter(key => port[key] !== undefined)),
      override: device.port_overrides?.find(entry => entry.port_idx === port.port_idx) ?? null,
    }));
    return { device: { id: device._id.toLowerCase(), mac: device.mac.toLowerCase(), name: device.name ?? null }, ports: switchPorts, count: switchPorts.length };
  }
  const resource = resources[operation.resource!]!;
  const records = (await fetchRecords(ctx, site.internalReference, resource)).filter(record => resource.keep?.(record) ?? true);
  if (operation.action === 'show') {
    const id = recordId(values.id);
    const record = findRecord(records, id);
    if (!record) throw new ToolError('NOT_FOUND', `No ${resource.label} has this ID.`);
    return { record: recordView(ctx, resource, record) };
  }
  return { records: records.map(record => recordView(ctx, resource, record)), count: records.length };
}

// The request as the caller named it. It alone binds a request ID, so a replay never depends on controller state.
async function requestInput(operation: InternalOperation, values: Record<string, string>): Promise<Row> {
  const system = systemHandlers[operation.resource!];
  if (system) return system.input(operation, values);
  const body = operation.bodySchema ? { changes: await bodyChanges(operation, values) } : {};
  if (operation.resource === 'client' || operation.resource === 'client-metadata') return { mac: normalizeMac(values.mac!, '--mac'), ...body };
  if (operation.resource === 'switch-port') {
    return { mac: normalizeMac(values['device-mac']!, '--device-mac'), port: Number(values.port), ...body };
  }
  return { ...(operation.action === 'create' ? {} : { id: recordId(values.id) }), ...body };
}

const firstStage = ['client', 'client-metadata', 'switch-port', 'port-profile', 'static-route', 'traffic-route', 'port-forward', 'nat'];

function binding(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, input: Row): string {
  const schemaHash = firstStage.includes(operation.resource!) ? settingsHash : systemHash;
  return digest({ apiSurface: 'internal', identity: ctx.identity, schemaHash, operation: operation.id,
    site: site.id, siteReference: site.internalReference, input, grants: [operation.operationName] });
}

async function planClient(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, input: Row): Promise<Planned> {
  const mac = input.mac as string;
  const user = await knownUser(ctx, site.internalReference, mac);
  const id = user._id.toLowerCase();
  if (operation.resource === 'client-metadata') {
    const changes = input.changes as Row;
    const current = { id, mac, name: user.name ?? '', note: user.note ?? '' };
    return { method: 'PUT', surface: 'v1', subpath: `/rest/user/${id}`, target: id, body: { _id: id, ...changes },
      state: current, projection: { mac, ...changes }, noop: changesNothing(changes, current) };
  }
  const blocked = user.blocked === true;
  const cmd = { block: 'block-sta', unblock: 'unblock-sta', reconnect: 'kick-sta' }[operation.action as 'block' | 'unblock' | 'reconnect'];
  return { method: 'POST', surface: 'v1', subpath: '/cmd/stamgr', target: id, body: { cmd, mac }, state: { id, mac, blocked },
    projection: operation.action === 'reconnect' ? { mac, cmd } : { mac, blocked: operation.action === 'block' },
    noop: operation.action !== 'reconnect' && blocked === (operation.action === 'block') };
}

async function planSwitchPort(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, input: Row): Promise<Planned> {
  const mac = input.mac as string;
  const port = input.port as number;
  const device = await fetchDevice(ctx, site.internalReference, mac);
  if (!device.port_table?.some(entry => entry.port_idx === port)) throw new ToolError('NOT_FOUND', `This device has no port ${port}.`);
  const id = device._id.toLowerCase();
  const overrides = device.port_overrides ?? [];
  const existing = overrides.find(entry => entry.port_idx === port);
  const base = { method: 'PUT' as const, surface: 'v1' as const, subpath: `/rest/device/${id}`, target: id,
    state: { id, mac, port_overrides: overrides }, switchPort: { mac, port } };
  if (operation.action === 'reset') {
    return { ...base, body: { port_overrides: overrides.filter(entry => entry.port_idx !== port) }, projection: { port_idx: port }, noop: !existing };
  }
  const changes = input.changes as Row;
  const entry = { ...existing, port_idx: port, ...changes };
  if ('speed' in changes || 'autoneg' in changes) {
    const fields = entry as Row;
    if (changes.speed !== undefined && fields.autoneg !== false) invalid('A fixed speed needs autoneg: false.');
    if (fields.autoneg === false && fields.speed === undefined) invalid('autoneg: false needs a speed.');
  }
  // The controller replaces the whole array, so every other port's entry is sent back as read.
  const next = existing ? overrides.map(row => row.port_idx === port ? entry : row) : [...overrides, entry];
  return { ...base, body: { port_overrides: next }, projection: { port_idx: port, ...changes },
    noop: existing !== undefined && changesNothing(changes, existing) };
}

// Refuses only a broken rule that reads a field the change alters, so a stored record of a shape these checks do not know stays editable.
function checkChange(resource: Resource, changes: Row, stored: Row, merged: Row): void {
  resource.check(merged, (fields, message) => {
    if (fields.some(field => field in changes && !same(changes[field], stored[field]))) invalid(message);
  });
}

async function planRecord(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, input: Row): Promise<Planned> {
  const resource = resources[operation.resource!]!;
  const everything = await fetchRecords(ctx, site.internalReference, resource);
  const records = everything.filter(record => resource.keep?.(record) ?? true);
  const surface = resource.surface;
  if (operation.action === 'create') {
    const changes = input.changes as Row;
    const missing = settingsSchema(ctx.version, resource.schema).createRequired!.filter(key => changes[key] === undefined);
    if (missing.length) invalid(`Request body needs ${missing.join(', ')}.`);
    const desired = resource.normalize({ ...resource.defaults, ...changes });
    resource.check(desired, (_, message) => invalid(message));
    const identical = records.find(record => changesNothing(desired, complete(resource, record)));
    const shared = { method: 'POST' as const, surface, subpath: resource.path };
    if (identical) {
      return { ...shared, target: identical._id.toLowerCase(), body: desired, state: { existing: identical }, projection: desired, noop: true };
    }
    if (everything.some(record => record[resource.nameKey] === desired[resource.nameKey])) {
      throw new ToolError('NAME_CONFLICT', `Another ${resource.label} already has this ${resource.nameKey}. Update it, or choose another ${resource.nameKey}.`);
    }
    if (operation.resource === 'nat') {
      const used = records.filter(record => record.is_predefined !== true).map(record => Number(record.rule_index) || 0);
      Object.assign(desired, { rule_index: desired.rule_index ?? Math.max(0, ...used) + 1, setting_preference: 'manual', is_predefined: false });
    }
    return { ...shared, target: null, body: desired, state: { existing: null, ruleIndex: desired.rule_index ?? null }, projection: desired, noop: false };
  }

  const id = input.id as string;
  const current = findRecord(records, id);
  if (!current) throw new ToolError('NOT_FOUND', `No ${resource.label} has this ID.`);
  const removing = operation.action === 'delete';
  if (current.is_predefined === true || current[removing ? 'attr_no_delete' : 'attr_no_edit'] === true ||
      (operation.resource === 'nat' && current.setting_preference !== undefined && current.setting_preference !== 'manual')) {
    throw new ToolError('PROTECTED_RECORD', `The controller manages this ${resource.label}, so it cannot be ${removing ? 'deleted' : 'changed'}.`);
  }
  const shared = { surface, subpath: `${resource.path}/${id}`, target: id, state: current };
  if (removing) return { ...shared, method: 'DELETE', body: undefined, projection: { deleted: id }, noop: false };
  const changes = resource.normalize(input.changes as Row);
  const locked = resource.fixed?.find(field => field in changes && changes[field] !== current[field]);
  if (locked) invalid(`${locked} cannot change. Delete the ${resource.label} and create another.`);
  const merged = { ...current, ...changes };
  const stored = complete(resource, current);
  checkChange(resource, changes, stored, merged);
  return { ...shared, method: 'PUT', body: merged, projection: changes, noop: changesNothing(changes, stored) };
}

function operationFor(id: string): InternalOperation {
  return internalCatalogue.find(operation => operation.id === id)!;
}

async function prepare(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, values: Record<string, string>): Promise<InternalChange> {
  const input = await requestInput(operation, values);
  const system = systemHandlers[operation.resource!];
  const plan = system ? system.plan : operation.resource === 'client' || operation.resource === 'client-metadata' ? planClient
    : operation.resource === 'switch-port' ? planSwitchPort : planRecord;
  return { ...await plan(ctx, operation, site, input), site, binding: binding(ctx, operation, site, input), grants: [operation.operationName] };
}

function acknowledge(ctx: InternalContext, operation: InternalOperation, response: unknown, record: Intent): string | null {
  const system = systemHandlers[operation.resource!];
  if (system) return system.acknowledge(ctx, operation, response, record);
  if (operation.resource === 'client') {
    validated(ctx, 'commandResponse', response);
    return record.target;
  }
  if (operation.resource === 'client-metadata') {
    if (validateRestUserResponse(ctx.version, response, ctx.redactor)[0]?._id.toLowerCase() !== record.target) mismatch();
    return record.target;
  }
  const surface = operation.resource === 'switch-port' ? 'v1' : resources[operation.resource!]!.surface;
  let returned: unknown;
  if (surface === 'v1') {
    validated(ctx, 'v1Response', response);
    returned = (response as { data: unknown[] }).data[0];
  } else {
    returned = Array.isArray(response) ? response[0] : response;
  }
  const id = (returned as { _id?: unknown } | null | undefined)?._id;
  if (operation.action === 'create') {
    if (typeof id !== 'string' || !objectIdPattern.test(id)) mismatch();
    return id.toLowerCase();
  }
  // A v1 update must return the record it changed. A v2 update may answer with no body.
  if (operation.action !== 'delete' && (surface === 'v1' || typeof id === 'string') && String(id).toLowerCase() !== record.target) mismatch();
  return record.target;
}

async function verify(ctx: InternalContext, siteReference: string, record: Intent): Promise<boolean> {
  const operation = operationFor(record.operation);
  const system = systemHandlers[operation.resource!];
  if (system) return system.verify(ctx, siteReference, operation, record);
  const matches = (row: Row) => digest(pick(row, record.bodyKeys)) === record.bodyHash;
  // A reconnect leaves nothing on the controller to read back.
  if (operation.action === 'reconnect') return false;
  if (operation.resource === 'client' || operation.resource === 'client-metadata') {
    const user = await fetchUserById(ctx, siteReference, record.target!);
    if (!user) return false;
    return matches({ ...user, mac: user.mac.toLowerCase(), blocked: user.blocked === true, name: user.name ?? '', note: user.note ?? '' });
  }
  if (operation.resource === 'switch-port') {
    const device = await fetchDevice(ctx, siteReference, record.switchPort!.mac);
    if (device._id.toLowerCase() !== record.target) return false;
    const entry = device.port_overrides?.find(row => row.port_idx === record.switchPort!.port);
    return operation.action === 'reset' ? !entry : entry !== undefined && matches(entry);
  }
  const resource = resources[operation.resource!]!;
  if (!record.target) return false;
  const records = await fetchRecords(ctx, siteReference, resource);
  const current = findRecord(records, record.target);
  return operation.action === 'delete' ? !current : current !== undefined && matches(complete(resource, current));
}

export const internalSettingsKind: ChangeKind = {
  prepare,
  matches: async (ctx, operation, site, values, previous) => previous.binding === binding(ctx, operation, site, await requestInput(operation, values)),
  acknowledge,
  verify,
  result: (operation, response) => systemHandlers[operation.resource!]?.result?.(operation, response) ?? {},
};
