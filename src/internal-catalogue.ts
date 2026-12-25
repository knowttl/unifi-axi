export interface InternalFlag {
  name: string;
  type: 'string' | 'switch';
  required: boolean;
  default?: unknown;
}

export interface InternalOperation {
  id: string;
  command: string;
  operationName: string;
  apiSurface: 'internal';
  method: 'GET' | 'PUT' | 'POST';
  path: string;
  effect: 'read' | 'write';
  status: 'implemented';
  summary: string;
  versions: readonly string[];
  flags: readonly InternalFlag[];
  requiresBodyFile?: boolean;
}

export const internalVersions = ['11.1.61'] as const;

export const internalCatalogue: readonly InternalOperation[] = [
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

export const internalReadOperations = new Set(internalCatalogue.filter(op => op.effect === 'read').map(op => op.id));
export const internalWriteOperations = new Set(internalCatalogue.filter(op => op.effect === 'write').map(op => op.id));

export function findInternalOperation(command: string): InternalOperation | undefined {
  return internalCatalogue.find(op => op.command === command);
}

export function internalExamplesFor(operation: InternalOperation): string[] {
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
