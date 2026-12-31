export interface InternalFlag {
  name: string;
  type: 'string' | 'switch' | 'integer';
  required: boolean;
  default?: unknown;
  schema?: { type: string; minimum?: number; maximum?: number };
}

export interface InternalOperation {
  id: string;
  command: string;
  operationName: string;
  apiSurface: 'internal';
  method: 'GET' | 'PUT' | 'POST' | 'DELETE';
  path: string;
  effect: 'read' | 'write';
  status: 'implemented';
  summary: string;
  versions: readonly string[];
  flags: readonly InternalFlag[];
  requiresBodyFile?: boolean;
  // Set on the settings operations beyond DHCP reservations.
  resource?: string;
  action?: string;
  bodySchema?: string;
}

export const internalVersions = ['11.1.61'] as const;

const site: InternalFlag = { name: 'site', type: 'string', required: false };
const mac: InternalFlag = { name: 'mac', type: 'string', required: true };
const deviceMac: InternalFlag = { name: 'device-mac', type: 'string', required: true };
const port: InternalFlag = { name: 'port', type: 'integer', required: true, schema: { type: 'integer', minimum: 1, maximum: 512 } };
const recordId: InternalFlag = { name: 'id', type: 'string', required: true };
const bodyFile: InternalFlag = { name: 'body-file', type: 'string', required: true };
const v1 = '/proxy/network/api/s/{site}';
const v2 = '/proxy/network/v2/api/site/{site}';

type Row = Pick<InternalOperation, 'command' | 'operationName' | 'method' | 'path' | 'summary' | 'resource' | 'action' | 'flags' | 'bodySchema'>;

function records(command: string, resource: string, names: [string, string], label: string, path: string, bodySchema: string): Row[] {
  const [one, many] = names;
  const row = (action: string, operationName: string, method: InternalOperation['method'], summary: string, flags: InternalFlag[], suffix = ''): Row => ({
    command: `${command} ${action}`, operationName, method, path: `${path}${suffix}`, summary, resource, action, flags: [site, ...flags],
    ...(flags.includes(bodyFile) ? { bodySchema } : {}),
  });
  return [
    row('list', `list${many}`, 'GET', `List ${label}s`, []),
    row('show', `get${one}`, 'GET', `Show one ${label}`, [recordId]),
    row('create', `create${one}`, 'POST', `Create a ${label}`, [bodyFile]),
    row('update', `update${one}`, 'PUT', `Change fields of a ${label}`, [recordId, bodyFile], '/{id}'),
    row('delete', `delete${one}`, 'DELETE', `Delete a ${label}`, [recordId], '/{id}'),
  ];
}

function client(action: string, operationName: string, summary: string): Row {
  return { command: `client ${action}`, operationName, method: 'POST', path: `${v1}/cmd/stamgr`, summary, resource: 'client', action, flags: [site, mac] };
}

// In ID order: a new operation goes at the end so that no ID moves.
const settingsRows: Row[] = [
  client('block', 'blockClient', 'Block a client'),
  client('unblock', 'unblockClient', 'Unblock a client'),
  client('reconnect', 'reconnectClient', 'Disconnect a client so that it reconnects'),
  { command: 'client metadata list', operationName: 'listClientMetadata', method: 'GET', path: `${v1}/rest/user`,
    summary: 'List known clients with their alias, note and blocked state', resource: 'client-metadata', action: 'list',
    flags: [site, { ...mac, required: false }, { name: 'blocked', type: 'switch', required: false }] },
  { command: 'client metadata show', operationName: 'getClientMetadata', method: 'GET', path: `${v1}/rest/user`,
    summary: 'Show one known client with its alias, note and blocked state', resource: 'client-metadata', action: 'show', flags: [site, mac] },
  { command: 'client metadata set', operationName: 'setClientMetadata', method: 'PUT', path: `${v1}/rest/user/{userId}`,
    summary: 'Set the alias or note of a known client', resource: 'client-metadata', action: 'set', flags: [site, mac, bodyFile], bodySchema: 'clientMetadata' },
  { command: 'switch port list', operationName: 'listSwitchPorts', method: 'GET', path: `${v1}/stat/device/{mac}`,
    summary: 'List the ports of a device with their overrides', resource: 'switch-port', action: 'list', flags: [site, deviceMac] },
  { command: 'switch port set', operationName: 'setSwitchPort', method: 'PUT', path: `${v1}/rest/device/{id}`,
    summary: 'Change the override of one switch port and keep every other port', resource: 'switch-port', action: 'set',
    flags: [site, deviceMac, port, bodyFile], bodySchema: 'portOverride' },
  { command: 'switch port reset', operationName: 'resetSwitchPort', method: 'PUT', path: `${v1}/rest/device/{id}`,
    summary: 'Remove the override of one switch port and keep every other port', resource: 'switch-port', action: 'reset', flags: [site, deviceMac, port] },
  ...records('switch port-profile', 'port-profile', ['PortProfile', 'PortProfiles'], 'switch port profile', `${v1}/rest/portconf`, 'portProfile'),
  ...records('route static', 'static-route', ['StaticRoute', 'StaticRoutes'], 'static route', `${v1}/rest/routing`, 'staticRoute'),
  ...records('route traffic', 'traffic-route', ['TrafficRoute', 'TrafficRoutes'], 'policy-based traffic route', `${v2}/trafficroutes`, 'trafficRoute'),
  ...records('port-forward', 'port-forward', ['PortForward', 'PortForwards'], 'port forwarding rule', `${v1}/rest/portforward`, 'portForward'),
  ...records('nat', 'nat', ['NatRule', 'NatRules'], 'NAT rule', `${v2}/nat`, 'natRule'),
];

const reservationCatalogue: readonly InternalOperation[] = [
  {
    id: 'INT-001',
    command: 'client reservation list',
    operationName: 'listClientReservations',
    apiSurface: 'internal',
    method: 'GET',
    path: '/proxy/network/api/s/{site}/rest/user',
    effect: 'read',
    status: 'implemented',
    summary: 'List DHCP fixed IP reservations via the unofficial, opt-in internal controller API',
    versions: internalVersions,
    flags: [
      { name: 'site', type: 'string', required: false },
      { name: 'mac', type: 'string', required: false },
      { name: 'network-id', type: 'string', required: false },
      { name: 'all', type: 'switch', required: false },
    ],
  },
  {
    id: 'INT-002',
    command: 'client reservation show',
    operationName: 'getClientReservation',
    apiSurface: 'internal',
    method: 'GET',
    path: '/proxy/network/api/s/{site}/rest/user/{userId}',
    effect: 'read',
    status: 'implemented',
    summary: 'Show a DHCP fixed IP reservation by user ID or MAC address via the unofficial, opt-in internal controller API',
    versions: internalVersions,
    flags: [
      { name: 'site', type: 'string', required: false },
      { name: 'user-id', type: 'string', required: false },
      { name: 'mac', type: 'string', required: false },
    ],
  },
  {
    id: 'INT-003',
    command: 'client reservation set',
    operationName: 'setClientReservation',
    apiSurface: 'internal',
    method: 'PUT',
    path: '/proxy/network/api/s/{site}/rest/user/{userId}',
    effect: 'write',
    status: 'implemented',
    summary: 'Set or change a DHCP fixed IP reservation (use_fixedip, fixed_ip, network_id only) via the unofficial, opt-in internal controller API',
    versions: internalVersions,
    requiresBodyFile: true,
    flags: [
      { name: 'site', type: 'string', required: false },
      { name: 'body-file', type: 'string', required: true },
    ],
  },
  {
    id: 'INT-004',
    command: 'client reservation clear',
    operationName: 'clearClientReservation',
    apiSurface: 'internal',
    method: 'PUT',
    path: '/proxy/network/api/s/{site}/rest/user/{userId}',
    effect: 'write',
    status: 'implemented',
    summary: 'Clear a DHCP fixed IP reservation (use_fixedip: false) via the unofficial, opt-in internal controller API',
    versions: internalVersions,
    flags: [
      { name: 'site', type: 'string', required: false },
      { name: 'user-id', type: 'string', required: false },
      { name: 'mac', type: 'string', required: false },
    ],
  },
];

export const internalCatalogue: readonly InternalOperation[] = [
  ...reservationCatalogue,
  ...settingsRows.map((row, index): InternalOperation => ({
    ...row,
    id: `INT-${String(reservationCatalogue.length + index + 1).padStart(3, '0')}`,
    apiSurface: 'internal',
    effect: row.method === 'GET' ? 'read' : 'write',
    status: 'implemented',
    summary: `${row.summary} via the unofficial, opt-in internal controller API`,
    versions: internalVersions,
    ...(row.bodySchema ? { requiresBodyFile: true } : {}),
  })),
];

export const internalReadOperations = new Set(internalCatalogue.filter(op => op.effect === 'read').map(op => op.id));
export const internalWriteOperations = new Set(internalCatalogue.filter(op => op.effect === 'write').map(op => op.id));

export function findInternalOperation(command: string): InternalOperation | undefined {
  return internalCatalogue.find(op => op.command === command);
}

export function internalExamplesFor(operation: InternalOperation): string[] {
  if (operation.resource) {
    const values: Record<string, string> = { mac: '<aa:bb:cc:dd:ee:ff>', 'device-mac': '<aa:bb:cc:dd:ee:ff>', port: '<n>', id: '<record-id>', 'body-file': '<absolute-json-path>' };
    const example = [`unifi-axi ${operation.command} --profile <name>`,
      ...operation.flags.filter(flag => flag.required).map(flag => `--${flag.name} ${values[flag.name]}`)].join(' ');
    return [`unifi-axi ${operation.command} --help`, example,
      ...(operation.effect === 'write' ? [`${example} --execute --confirm <digest> --request-id <stable-id>`] : [])];
  }
  if (operation.id === 'INT-001') {
    return ['unifi-axi client reservation list --help', 'unifi-axi client reservation list --profile <name>'];
  }
  if (operation.id === 'INT-002') {
    return ['unifi-axi client reservation show --help', 'unifi-axi client reservation show --profile <name> --mac <aa:bb:cc:dd:ee:ff>'];
  }
  if (operation.id === 'INT-003') {
    return [
      'unifi-axi client reservation set --help',
      'unifi-axi client reservation set --profile <name> --body-file <absolute-json-path>',
      'unifi-axi client reservation set --profile <name> --body-file <absolute-json-path> --execute --confirm <digest> --request-id <stable-id>',
    ];
  }
  return [
    'unifi-axi client reservation clear --help',
    'unifi-axi client reservation clear --profile <name> --mac <aa:bb:cc:dd:ee:ff>',
    'unifi-axi client reservation clear --profile <name> --mac <aa:bb:cc:dd:ee:ff> --execute --confirm <digest> --request-id <stable-id>',
  ];
}
