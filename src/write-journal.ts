import { homedir } from 'node:os';
import { dirname, isAbsolute, join } from 'node:path';
import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { PrivateFiles } from './private-file.js';
import { ToolError } from './security.js';
import { writeOperations } from './catalogue.js';
import { internalWriteOperations } from './internal-catalogue.js';
import type { VendorFailure } from './transport.js';

function canonical(item: unknown): unknown {
  if (Array.isArray(item)) return item.map(canonical);
  if (item && typeof item === 'object') return Object.fromEntries(Object.entries(item).sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => [key, canonical(value)]));
  return item;
}

export function digest(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(canonical(value))).digest('hex');
}

export interface AckDigest {
  salt: string;
  hash: string;
}

const hash = /^[a-f0-9]{64}$/;

export function saltedDigest(value: unknown): AckDigest {
  const salt = randomBytes(32).toString('hex');
  const digestHash = createHmac('sha256', Buffer.from(salt, 'hex')).update(JSON.stringify(canonical(value))).digest('hex');
  return { salt, hash: digestHash };
}

export function matchesSaltedDigest(expected: AckDigest, value: unknown): boolean {
  if (!hash.test(expected.salt) || !hash.test(expected.hash)) return false;
  const actual = createHmac('sha256', Buffer.from(expected.salt, 'hex')).update(JSON.stringify(canonical(value))).digest();
  return timingSafeEqual(actual, Buffer.from(expected.hash, 'hex'));
}

export interface Intent {
  version: 1;
  auditId: string;
  binding: string;
  identity: string;
  confirmation: string;
  operation: string;
  site: string;
  target: string | null;
  outcome: 'not-sent' | 'unknown' | 'accepted' | 'verified' | 'no-op' | 'rejected';
  rejection?: VendorFailure;
  bodyHash: string;
  bodyKeys: string[];
  selectors?: Record<string, string>;
  targets?: string[];
  switchPort?: { mac: string; port: number };
  ackDigest?: AckDigest;
}

const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const objectId = /^[a-f0-9]{24}$/i;
function corrupt(): never { throw new ToolError('WRITE_JOURNAL_INVALID', 'Incomplete or corrupt request ownership. Never retry this ID with a mutation.'); }

export class WriteJournal {
  private readonly files = new PrivateFiles();
  readonly directory: string;

  constructor(config: string, profile: string, readonly requestId: string) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(requestId)) throw new ToolError('INVALID_ARGUMENT', 'request-id must contain 1-128 letters, digits, dots, underscores or hyphens.');
    const base = process.env.UNIFI_AXI_WRITE_LOG ?? join(process.env.XDG_STATE_HOME && isAbsolute(process.env.XDG_STATE_HOME)
      ? process.env.XDG_STATE_HOME : join(homedir(), '.local/state'), 'unifi-axi', 'writes.log');
    if (!isAbsolute(base)) throw new ToolError('CONFIG_INVALID', 'UNIFI_AXI_WRITE_LOG must be an absolute private directory.');
    this.directory = join(base, digest({ config, profile }), digest(requestId));
  }

  async read(): Promise<Intent | undefined> {
    let text: string;
    try {
      for (const path of [dirname(dirname(this.directory)), dirname(this.directory), this.directory]) await this.files.verifyDirectory(path);
      text = await this.files.read(join(this.directory, 'intent.json'), true);
    }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      // An empty claim left by an interrupted owner is never permission to retry.
      const { lstat } = await import('node:fs/promises');
      try { await lstat(this.directory); } catch (missing) {
        if ((missing as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
        throw missing;
      }
      return corrupt();
    }
    let value: Intent;
    try { value = JSON.parse(text) as Intent; } catch { return corrupt(); }
    const isInternal = typeof value?.operation === 'string' && internalWriteOperations.has(value.operation);
    const validTarget = (target: unknown) => target === null || (typeof target === 'string' && (isInternal ? objectId.test(target) : uuid.test(target)));
    if (!value || value.version !== 1 || !uuid.test(value.auditId) ||
        ![value.binding, value.identity, value.confirmation, value.bodyHash].every(item => typeof item === 'string' && hash.test(item)) ||
        (!writeOperations.has(value.operation) && !isInternal) || typeof value.site !== 'string' || !uuid.test(value.site) ||
        !validTarget(value.target) ||
        !['not-sent', 'unknown', 'accepted', 'verified', 'no-op', 'rejected'].includes(value.outcome) ||
        (value.outcome === 'rejected' && (!value.rejection || !Number.isInteger(value.rejection.status) || value.rejection.status < 400 || value.rejection.status >= 500)) ||
        (value.rejection !== undefined && (value.outcome !== 'rejected' ||
          Object.entries(value.rejection).some(([key, item]) => key !== 'status' && (!['code', 'message', 'requestId'].includes(key) || typeof item !== 'string')))) ||
        !Array.isArray(value.bodyKeys) || value.bodyKeys.some(key => typeof key !== 'string') ||
        (value.selectors !== undefined && (!value.selectors || typeof value.selectors !== 'object' || Array.isArray(value.selectors) ||
          Object.entries(value.selectors).some(([key, item]) => !['source-firewall-zone-id', 'destination-firewall-zone-id'].includes(key) || typeof item !== 'string' || !uuid.test(item)))) ||
        (value.targets !== undefined && (!Array.isArray(value.targets) || value.targets.some(id => typeof id !== 'string' || !uuid.test(id)) || new Set(value.targets.map(id => id.toLowerCase())).size !== value.targets.length)) ||
        (value.ackDigest !== undefined && (!value.ackDigest || typeof value.ackDigest !== 'object' || Array.isArray(value.ackDigest) ||
          Object.keys(value.ackDigest).sort().join() !== 'hash,salt' ||
          typeof value.ackDigest.salt !== 'string' || !hash.test(value.ackDigest.salt) ||
          typeof value.ackDigest.hash !== 'string' || !hash.test(value.ackDigest.hash))) ||
        (value.switchPort !== undefined && (!isInternal || !value.switchPort || typeof value.switchPort !== 'object' ||
          Object.keys(value.switchPort).sort().join() !== 'mac,port' || typeof value.switchPort.mac !== 'string' ||
          !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(value.switchPort.mac) || !Number.isInteger(value.switchPort.port) || value.switchPort.port < 1)) ||
        (['OP-043', 'OP-076'].includes(value.operation) && value.targets === undefined) ||
        (value.operation === 'OP-045' && ['accepted', 'verified'].includes(value.outcome) && !value.targets?.length) ||
        Object.keys(value).filter(key => !['selectors', 'targets', 'switchPort', 'rejection', 'ackDigest'].includes(key)).sort().join() !== 'auditId,binding,bodyHash,bodyKeys,confirmation,identity,operation,outcome,site,target,version') return corrupt();
    value.site = value.site.toLowerCase();
    value.target = value.target?.toLowerCase() ?? null;
    return value;
  }

  async claim(intent: Omit<Intent, 'version' | 'auditId' | 'outcome'>): Promise<Intent> {
    if (process.platform === 'win32') throw new ToolError('WRITE_UNSUPPORTED', 'Durable native Windows writes are pending verification.');
    const namespace = dirname(this.directory);
    await this.files.directory(dirname(namespace));
    await this.files.directory(namespace);
    try { await this.files.directory(this.directory, true); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'EEXIST') throw new ToolError('WRITE_OWNED', 'This request ID is already owned. Use write show or write reconcile.');
      throw error;
    }
    const record: Intent = { version: 1, auditId: randomUUID(), outcome: 'not-sent', ...intent };
    await this.save(record);
    return record;
  }

  async save(intent: Intent): Promise<void> {
    await this.files.write(join(this.directory, 'intent.json'), JSON.stringify(intent) + '\n');
    await this.files.syncDirectory(this.directory);
  }

  async observe(outcome: Intent['outcome']): Promise<void> {
    await this.files.write(join(this.directory, 'observation.json'), JSON.stringify({ outcome, checkedAt: new Date().toISOString() }) + '\n');
    await this.files.syncDirectory(this.directory);
  }
}

export function rejectionMessage(party: 'vendor' | 'controller', status?: number): string {
  const denied = status === 401 || status === 403 ? ` with HTTP ${status}, so nothing was changed` : '';
  return `The ${party} refused this request${denied}. This request ID is final. Preview a corrected request with a new ID.`;
}
