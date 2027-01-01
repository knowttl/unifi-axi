import { createHash } from 'node:crypto';
import { readFile, stat } from 'node:fs/promises';
import { isIP } from 'node:net';
import { isAbsolute } from 'node:path';
import { hideSecrets, normalizeMac, type InternalContext } from './internal-context.js';
import {
  bodyChanges, changesNothing, defined, invalid, list, matchesRecord, mismatch, pick, readData, recordId, settingsSchema, validated,
  type Planned, type Row, type SystemHandler,
} from './internal-shared.js';
import { ToolError } from './security.js';
import { queryInternal, readInternalJson } from './transport.js';
import type { Intent } from './write-journal.js';

type Device = Row & { _id: string; mac: string; radio_table?: Row[] };

const shown = (ctx: InternalContext, value: Row): Row => ctx.redactor.showsVendorSecrets ? value : hideSecrets(value) as Row;
const schemaFields = (ctx: InternalContext, name: string) => Object.keys(settingsSchema(ctx.version, name).properties!);

// A v1 update returns the record it changed.
function changedRecord(ctx: InternalContext, response: unknown, record: Intent): string | null {
  validated(ctx, 'v1Response', response);
  if ((response as { data: Row[] }).data[0]?._id?.toString().toLowerCase() !== record.target) mismatch();
  return record.target;
}

function accepted(ctx: InternalContext, response: unknown, record: Intent): string | null {
  validated(ctx, 'commandResponse', response);
  return record.target;
}

async function command(ctx: InternalContext, siteReference: string, subpath: string, body: Row): Promise<Row[]> {
  const payload = await queryInternal(ctx.selected.profile, ctx.secret, siteReference, subpath, body, ctx.peer);
  validated(ctx, 'commandResponse', payload);
  return (payload as { data: Row[] }).data;
}

async function devices(ctx: InternalContext, siteReference: string, mac?: string): Promise<Device[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, `/stat/device${mac ? `/${mac}` : ''}`, undefined, ctx.peer);
  validated(ctx, 'deviceResponse', payload);
  return (payload as { data: Device[] }).data;
}

async function deviceByMac(ctx: InternalContext, siteReference: string, mac: string): Promise<Device> {
  const device = (await devices(ctx, siteReference, mac)).find(row => row.mac.toLowerCase() === mac);
  if (!device) throw new ToolError('NOT_FOUND', `Unknown device: no device with MAC ${mac} exists on this site.`);
  return device;
}

const deviceById = async (ctx: InternalContext, siteReference: string, id: string) =>
  (await devices(ctx, siteReference)).find(row => row._id.toLowerCase() === id);
const deviceMac = (values: Record<string, string>) => normalizeMac(values['device-mac']!, '--device-mac');
const put = (id: string) => ({ method: 'PUT' as const, surface: 'v1' as const, target: id });
const post = (subpath: string, body: Row) => ({ method: 'POST' as const, surface: 'v1' as const, subpath, body });

const radioFields = ['radio', 'name', 'channel', 'ht', 'tx_power_mode', 'tx_power', 'min_rssi_enabled', 'min_rssi'];
const radioBands = ['ng', 'na', '6e'];

// Controllers store these as numbers or as text.
function radioView(entry: Row): Row {
  const view = defined(entry, radioFields);
  for (const key of ['channel', 'tx_power']) if (view[key] !== undefined) view[key] = String(view[key]);
  for (const key of ['ht', 'min_rssi']) if (view[key] !== undefined && view[key] !== '') view[key] = Number(view[key]);
  return view;
}

function radios(device: Device): Row[] {
  if (!Array.isArray(device.radio_table) || !device.radio_table.length) throw new ToolError('NOT_FOUND', 'This device reports no radios.');
  return device.radio_table;
}

const radio: SystemHandler = {
  async read(ctx, _operation, site, values) {
    const device = await deviceByMac(ctx, site.internalReference, deviceMac(values));
    const found = radios(device).map(radioView);
    return { device: { id: device._id.toLowerCase(), mac: device.mac.toLowerCase(), name: device.name ?? null }, radios: found, count: found.length };
  },
  async input(operation, values) {
    const band = values.radio!;
    if (!radioBands.includes(band)) invalid(`--radio must be one of ${radioBands.join(', ')}.`);
    return { mac: deviceMac(values), radio: band, changes: await bodyChanges(operation, values) };
  },
  async plan(ctx, _operation, site, input) {
    const mac = input.mac as string, changes = input.changes as Row;
    const device = await deviceByMac(ctx, site.internalReference, mac);
    const table = radios(device);
    const entry = table.find(row => row.radio === input.radio);
    if (!entry) throw new ToolError('NOT_FOUND', `This device has no ${String(input.radio)} radio.`);
    const merged = { ...entry, ...changes };
    if (('tx_power_mode' in changes || 'tx_power' in changes) && merged.tx_power_mode === 'custom' && !/^\d+$/.test(String(merged.tx_power ?? ''))) {
      invalid('tx_power_mode custom needs a numeric tx_power.');
    }
    if (changes.min_rssi_enabled === true && merged.min_rssi === undefined) invalid('min_rssi_enabled needs min_rssi.');
    const id = device._id.toLowerCase();
    // The controller replaces the whole array, so every other radio is sent back as read.
    return { ...put(id), subpath: `/rest/device/${id}`, body: { radio_table: table.map(row => row === entry ? merged : row) },
      state: { id, mac, radio_table: table }, projection: { radio: input.radio, ...changes }, noop: changesNothing(changes, radioView(entry)) };
  },
  acknowledge: (ctx, _operation, response, record) => changedRecord(ctx, response, record),
  async verify(ctx, siteReference, _operation, record) {
    return list((await deviceById(ctx, siteReference, record.target!))?.radio_table).some(entry => matchesRecord(radioView(entry), record));
  },
};

const configDefaults = { name: '', led_override: 'default' };
const configView = (ctx: InternalContext, device: Device): Row => defined({ ...configDefaults, ...device }, schemaFields(ctx, 'deviceConfig'));

const deviceConfig: SystemHandler = {
  async read(ctx, _operation, site, values) {
    const device = await deviceByMac(ctx, site.internalReference, deviceMac(values));
    return { device: { id: device._id.toLowerCase(), mac: device.mac.toLowerCase(), ...configView(ctx, device) } };
  },
  async input(operation, values) { return { mac: deviceMac(values), changes: await bodyChanges(operation, values) }; },
  async plan(ctx, _operation, site, input) {
    const mac = input.mac as string, changes = input.changes as Row;
    const device = await deviceByMac(ctx, site.internalReference, mac);
    const id = device._id.toLowerCase(), current = configView(ctx, device);
    return { ...put(id), subpath: `/rest/device/${id}`, body: changes, state: { id, mac, ...current }, projection: changes, noop: changesNothing(changes, current) };
  },
  acknowledge: (ctx, _operation, response, record) => changedRecord(ctx, response, record),
  async verify(ctx, siteReference, _operation, record) {
    const device = await deviceById(ctx, siteReference, record.target!);
    return device !== undefined && matchesRecord(configView(ctx, device), record);
  },
};

const firmwareFields = ['name', 'model', 'type', 'version', 'upgradable', 'upgrade_to_firmware'];
const UPGRADING = 4;

const firmware: SystemHandler = {
  async read(ctx, _operation, site) {
    const found = (await devices(ctx, site.internalReference))
      .map(device => ({ id: device._id.toLowerCase(), mac: device.mac.toLowerCase(), ...defined(device, firmwareFields) }));
    return { devices: found, count: found.length };
  },
  async input(_operation, values) { return { mac: deviceMac(values) }; },
  async plan(ctx, _operation, site, input) {
    const mac = input.mac as string;
    const device = await deviceByMac(ctx, site.internalReference, mac);
    if (device.state === UPGRADING) throw new ToolError('UPGRADE_IN_PROGRESS', 'This device is already upgrading. Wait for it to finish, then list firmware again.');
    const id = device._id.toLowerCase();
    const upgradable = device.upgradable === true;
    const next = upgradable ? device.upgrade_to_firmware : device.version;
    if (typeof next !== 'string' || !next) throw new ToolError('RESPONSE_INVALID', 'The controller reports no firmware version for this device.');
    return { ...post('/cmd/devmgr', { cmd: 'upgrade', mac }), target: id,
      state: { id, mac, ...pick(device, ['version', 'upgradable', 'upgrade_to_firmware']) }, projection: { version: next }, noop: !upgradable };
  },
  acknowledge: (ctx, _operation, response, record) => accepted(ctx, response, record),
  async verify(ctx, siteReference, _operation, record) {
    const device = await deviceById(ctx, siteReference, record.target!);
    return device !== undefined && matchesRecord(device, record);
  },
};

const optionField = (optionId: string) => `dhcpd_user_option_${optionId}`;

async function network(ctx: InternalContext, siteReference: string, id: string): Promise<Row & { _id: string }> {
  const found = (await readData(ctx, siteReference, '/rest/networkconf')).find(row => row._id.toLowerCase() === id);
  if (!found) throw new ToolError('NOT_FOUND', 'Unknown network: no network has this --network-id.');
  if (found.purpose !== 'corporate' && found.purpose !== 'guest') invalid('Custom DHCP options apply only to corporate and guest networks.');
  return found;
}

function validateOptionValue(option: Row, value: string): void {
  const width = Number(option.width ?? 32);
  const [low, high] = option.signed === true ? [-(2 ** (width - 1)), 2 ** (width - 1) - 1] : [0, 2 ** width - 1];
  const valid: Record<string, () => boolean> = {
    boolean: () => value === 'true' || value === 'false',
    integer: () => /^-?\d+$/.test(value) && Number(value) >= low && Number(value) <= high,
    ipaddress: () => isIP(value) === 4,
    macaddress: () => /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(value),
    hexarray: () => /^[0-9A-F]{2}(:[0-9A-F]{2})*$/.test(value),
  };
  if (valid[String(option.type)]?.() === false) invalid(`value is not a valid ${String(option.type)} for this DHCP option.`);
}

const networkDhcpOption: SystemHandler = {
  async read(ctx, _operation, site, values) {
    const found = await network(ctx, site.internalReference, recordId(values['network-id'], 'network-id'));
    const options = await readData(ctx, site.internalReference, '/rest/dhcpoption');
    const set = options.filter(option => found[optionField(option._id.toLowerCase())])
      .map(option => ({ optionId: option._id.toLowerCase(), ...defined(option, ['name', 'code', 'type']), value: found[optionField(option._id.toLowerCase())] }));
    return { network: { id: found._id.toLowerCase(), name: found.name ?? null }, options: set, count: set.length };
  },
  async input(operation, values) {
    return { networkId: recordId(values['network-id'], 'network-id'), optionId: recordId(values['option-id'], 'option-id'),
      ...(operation.action === 'set' ? { changes: await bodyChanges(operation, values) } : {}) };
  },
  async plan(ctx, operation, site, input) {
    const found = await network(ctx, site.internalReference, input.networkId as string);
    const optionId = input.optionId as string, field = optionField(optionId);
    let value = '';
    if (operation.action === 'set') {
      const option = (await readData(ctx, site.internalReference, '/rest/dhcpoption')).find(row => row._id.toLowerCase() === optionId);
      if (!option) throw new ToolError('NOT_FOUND', 'Unknown DHCP option: no definition has this --option-id.');
      value = (input.changes as Row).value as string;
      validateOptionValue(option, value);
    }
    const id = found._id.toLowerCase();
    return { ...put(id), subpath: `/rest/networkconf/${id}`, body: { ...found, [field]: value }, state: found,
      projection: { [field]: value }, noop: String(found[field] ?? '') === value };
  },
  acknowledge: (ctx, _operation, response, record) => changedRecord(ctx, response, record),
  async verify(ctx, siteReference, _operation, record) {
    const found = (await readData(ctx, siteReference, '/rest/networkconf')).find(row => row._id.toLowerCase() === record.target);
    return found !== undefined && matchesRecord(Object.fromEntries(record.bodyKeys.map(key => [key, found[key] ?? ''])), record);
  },
};

// A setting of which a site holds exactly one record.
function setting(key: string, schema: string, check: (changes: Row, merged: Row) => void = () => {}): SystemHandler {
  async function current(ctx: InternalContext, site: string): Promise<Row & { _id: string }> {
    const record = (await readData(ctx, site, `/get/setting/${key}`))[0];
    if (!record) throw new ToolError('NOT_FOUND', `The controller holds no ${key} setting for this site.`);
    return record;
  }
  return {
    async read(ctx, _operation, site) {
      return { setting: shown(ctx, defined(await current(ctx, site.internalReference), schemaFields(ctx, schema))) };
    },
    async input(operation, values) { return { changes: await bodyChanges(operation, values) }; },
    async plan(ctx, _operation, site, input) {
      const changes = input.changes as Row;
      const stored = await current(ctx, site.internalReference);
      const merged = { ...stored, ...changes };
      check(changes, merged);
      const id = stored._id.toLowerCase();
      return { ...put(id), subpath: `/set/setting/${key}`, body: merged, state: stored, projection: changes, noop: changesNothing(changes, stored) };
    },
    acknowledge: (ctx, _operation, response, record) => changedRecord(ctx, response, record),
    async verify(ctx, siteReference, _operation, record) { return matchesRecord(await current(ctx, siteReference), record); },
  };
}

const backupFields = ['filename', 'datetime', 'time', 'size', 'version', 'format', 'days'];
const MAX_BACKUP_BYTES = 100 * 1024 * 1024;

const backups = (ctx: InternalContext, siteReference: string) => command(ctx, siteReference, '/cmd/backup', { cmd: 'list-backups' });

const fileDigest = (data: Buffer) => createHash('sha256').update(data).digest('hex');

async function backupFile(path: string): Promise<Buffer> {
  if (!isAbsolute(path)) invalid('--file requires an absolute path.');
  const info = await stat(path).catch(() => invalid('Unable to read the backup file. Check that the file exists and is readable.'));
  if (!info.isFile() || info.size === 0 || info.size > MAX_BACKUP_BYTES) invalid('--file must be a backup file of 1 byte to 100 MiB.');
  return readFile(path).catch(() => invalid('Unable to read the backup file. Check that the file exists and is readable.'));
}

const backup: SystemHandler = {
  async read(ctx, _operation, site) {
    const found = (await backups(ctx, site.internalReference)).map(entry => defined(entry, backupFields));
    return { backups: found, count: found.length };
  },
  async input(operation, values) {
    if (operation.action === 'create') return { days: Number(values.days ?? 0) };
    if (operation.action === 'restore') {
      const data = await backupFile(values.file!);
      return { file: values.file!, sha256: fileDigest(data), bytes: data.length };
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/.test(values.filename!)) invalid('Invalid --filename: expected a name that backup list reports.');
    return { filename: values.filename! };
  },
  async plan(ctx, operation, site, input): Promise<Planned> {
    if (operation.action === 'create') {
      return { ...post('/cmd/backup', { cmd: 'backup', days: input.days }), target: null, state: null, projection: { days: input.days }, noop: false };
    }
    if (operation.action === 'restore') {
      const data = await backupFile(input.file as string);
      const sha256 = fileDigest(data);
      if (sha256 !== input.sha256) throw new ToolError('WRITE_DRIFT', 'The backup file changed while it was read.');
      const boundary = `unifi-axi-${sha256.slice(0, 32)}`;
      const head = `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="backup.unf"\r\nContent-Type: application/octet-stream\r\n\r\n`;
      return { method: 'POST', surface: 'v1', subpath: '/cmd/restore', target: null, body: { bytes: data.length, sha256 },
        upload: { contentType: `multipart/form-data; boundary=${boundary}`, data: Buffer.concat([Buffer.from(head), data, Buffer.from(`\r\n--${boundary}--\r\n`)]) },
        state: null, projection: { sha256 }, noop: false };
    }
    const entry = (await backups(ctx, site.internalReference)).find(row => row.filename === input.filename);
    if (!entry) throw new ToolError('NOT_FOUND', 'No backup has this --filename.');
    return { ...post('/cmd/backup', { cmd: 'delete-backup', filename: input.filename }), target: null, state: entry,
      projection: { deleted: input.filename }, noop: false };
  },
  acknowledge: (ctx, _operation, response, record) => accepted(ctx, response, record),
  // Only a deletion leaves something to read back.
  async verify(ctx, siteReference, operation, record) {
    if (operation.action !== 'delete') return false;
    return !(await backups(ctx, siteReference)).some(entry => matchesRecord({ deleted: entry.filename }, record));
  },
  result(operation, response) {
    const url = (response as { data: Row[] }).data[0]?.url;
    return operation.action === 'create' && typeof url === 'string' ? { downloadPath: url } : {};
  },
};

const adminFields = ['name', 'email', 'role', 'is_super', 'permissions'];
const admins = (ctx: InternalContext, siteReference: string) => command(ctx, siteReference, '/cmd/sitemgr', { cmd: 'get-admins' });
const adminById = async (ctx: InternalContext, siteReference: string, id: string) =>
  (await admins(ctx, siteReference)).find(row => String(row._id).toLowerCase() === id);

const admin: SystemHandler = {
  async read(ctx, _operation, site) {
    const found = (await admins(ctx, site.internalReference)).map(row => ({ id: String(row._id).toLowerCase(), ...defined(row, adminFields) }));
    return { admins: found, count: found.length };
  },
  async input(operation, values) {
    return { id: recordId(values['admin-id'], 'admin-id'), ...(operation.action === 'set' ? { changes: await bodyChanges(operation, values) } : {}) };
  },
  async plan(ctx, operation, site, input) {
    const id = input.id as string;
    const current = await adminById(ctx, site.internalReference, id);
    if (!current) throw new ToolError('NOT_FOUND', 'No admin of this site has this --admin-id.');
    if (current.is_super === true) throw new ToolError('PROTECTED_RECORD', 'A super admin cannot be changed or revoked here.');
    const state = { id, ...pick(current, ['role', 'permissions']) };
    if (operation.action === 'revoke') {
      return { ...post('/cmd/sitemgr', { cmd: 'revoke-admin', admin: id }), target: id, state, projection: { revoked: id }, noop: false };
    }
    const role = (input.changes as Row).role;
    return { ...post('/cmd/sitemgr', { cmd: 'grant-admin', admin: id, role, permissions: current.permissions ?? [] }), target: id, state,
      projection: { role }, noop: current.role === role };
  },
  acknowledge: (ctx, _operation, response, record) => accepted(ctx, response, record),
  async verify(ctx, siteReference, operation, record) {
    const current = await adminById(ctx, siteReference, record.target!);
    return operation.action === 'revoke' ? !current : current !== undefined && matchesRecord(current, record);
  },
};

export const systemHandlers: Record<string, SystemHandler> = {
  'network-dhcp-option': networkDhcpOption,
  'device-radio': radio,
  'device-config': deviceConfig,
  'device-firmware': firmware,
  threat: setting('ips', 'threatSettings'),
  'country-block': setting('usg', 'countryBlock', (changes, merged) => {
    if (('geo_ip_filtering_enabled' in changes || 'geo_ip_filtering_countries' in changes) &&
        merged.geo_ip_filtering_enabled === true && !merged.geo_ip_filtering_countries) {
      invalid('Country blocking needs geo_ip_filtering_countries.');
    }
  }),
  'backup-schedule': setting('super_mgmt', 'backupSchedule'),
  syslog: setting('rsyslogd', 'syslog', (changes, merged) => {
    if (('enabled' in changes || 'ip' in changes) && merged.enabled === true && !merged.ip) invalid('Remote syslog needs an ip.');
  }),
  alerts: setting('mgmt', 'alerts'),
  backup,
  admin,
};
