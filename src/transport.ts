import { connect, checkServerIdentity } from 'node:tls';
import { Agent, request } from 'node:https';
import { isIP } from 'node:net';
import { earlierSecrets, type Profile } from './profiles.js';
import { Redactor, secretKeyPattern, ToolError } from './security.js';
import { setTimeout as delay } from 'node:timers/promises';

export interface ReadBudget { deadline: number; bytes: number }
export interface PeerIdentity { leaf: string; address: string }
interface Mutation {
  method: string;
  body: string | Buffer | undefined;
  contentType?: string;
  timeoutMs?: number;
  status: number | number[];
  bodyless?: boolean;
  allowEmpty?: boolean;
  peer: PeerIdentity;
  beforeSend: () => Promise<void>;
}
export function readBudget(): ReadBudget { return { deadline: Date.now() + 30_000, bytes: 8 * 1024 * 1024 }; }

let active = 0;
const waiting: (() => void)[] = [];

class Retryable extends ToolError {
  constructor(readonly wait: number) { super('UPSTREAM_ERROR', 'API temporarily unavailable.'); }
}

export interface VendorFailure { status: number; code?: string; message?: string; requestId?: string }
export class UpstreamError extends ToolError {
  constructor(readonly upstream: VendorFailure) {
    super(upstream.status === 404 ? 'NOT_FOUND' : 'UPSTREAM_ERROR',
      `API request failed (HTTP ${upstream.status}).${upstream.message ? ` ${upstream.message}` : ''}`);
  }
}

function vendorFailure(status: number, text: string, apiKey: string, mutation?: Mutation, earlier = false): UpstreamError {
  const redactor = new Redactor();
  redactor.register(apiKey);
  if (typeof mutation?.body === 'string') {
    const register = (value: unknown): void => {
      if (!value || typeof value !== 'object') return;
      for (const [key, child] of Object.entries(value)) {
        if (secretKeyPattern.test(key) && typeof child === 'string') redactor.register(child);
        else register(child);
      }
    };
    register(JSON.parse(mutation.body));
  }
  let body: unknown;
  try { body = JSON.parse(text); } catch { body = null; }
  const upstream: VendorFailure = { status };
  const clean = (value: string) => String(redactor.payload(value)).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 1000);
  // A refused write may answer with a list of errors. The first one that names a reason is used, or else
  // the hidden list as text. Any other body is used as text. A hosted run without the switch prints only what it printed before.
  const refused = mutation && [401, 403].includes(status);
  const record = Array.isArray(body) && refused && !earlier
    ? body.find((entry): entry is Record<string, unknown> => !!entry && typeof entry === 'object' && ['code', 'message', 'requestId'].some(key => typeof entry[key] === 'string'))
    : body;
  if (Array.isArray(body) && refused && !earlier && record === undefined) upstream.message = clean(JSON.stringify(redactor.payload(body))).trim();
  else if (record && typeof record === 'object') {
    for (const key of ['code', 'message', 'requestId'] as const) {
      const value = (record as Record<string, unknown>)[key];
      if (typeof value === 'string') upstream[key] = clean(value);
    }
    const meta = (record as Record<string, unknown>).meta;
    if (upstream.message === undefined && meta && typeof meta === 'object' && !Array.isArray(meta)) {
      const msg = (meta as Record<string, unknown>).msg;
      if (typeof msg === 'string' && msg.trim()) upstream.message = clean(msg);
    }
  } else if (refused && !earlier && text.trim()) upstream.message = clean(text).trim();
  return new UpstreamError(upstream);
}

export async function readJson(profile: Profile, apiKey: string, path: string, budget = readBudget(), peer?: PeerIdentity): Promise<unknown> {
  return readWithPrefix(profile, apiKey, '/proxy/network/integration', path, budget, peer);
}

const safeSiteRefPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

export function assertSafeSiteReference(siteReference: string): string {
  if (!safeSiteRefPattern.test(siteReference) || siteReference === '.' || siteReference === '..' || siteReference.includes('..')) {
    throw new ToolError('RESPONSE_INVALID', 'Controller returned an unsafe site internalReference.');
  }
  return siteReference;
}

export type InternalSurface = 'v1' | 'v2';

function internalPrefix(siteReference: string, surface: InternalSurface): string {
  const safeSite = encodeURIComponent(assertSafeSiteReference(siteReference));
  return surface === 'v2' ? `/proxy/network/v2/api/site/${safeSite}` : `/proxy/network/api/s/${safeSite}`;
}

export function internalPath(siteReference: string, surface: InternalSurface, subpath: string): string {
  return `${internalPrefix(siteReference, surface)}${subpath.startsWith('/') ? subpath : `/${subpath}`}`;
}

export async function readInternalJson(profile: Profile, keyValue: string, siteReference: string, subpath: string, budget = readBudget(), peer?: PeerIdentity, surface: InternalSurface = 'v1'): Promise<unknown> {
  return readWithPrefix(profile, keyValue, internalPrefix(siteReference, surface), subpath.startsWith('/') ? subpath : `/${subpath}`, budget, peer);
}

async function readWithPrefix(profile: Profile, keyValue: string, prefix: string, path: string, budget: ReadBudget, peer?: PeerIdentity): Promise<unknown> {
  const deadline = Math.min(budget.deadline, Date.now() + 10_000);
  const timeout = () => new ToolError('TIMEOUT', 'API request exceeded its deadline.');
  if (active >= 2) {
    await new Promise<void>((resolve, reject) => {
      const resume = () => { clearTimeout(timer); resolve(); };
      const timer = setTimeout(() => {
        waiting.splice(waiting.indexOf(resume), 1);
        reject(timeout());
      }, Math.max(0, deadline - Date.now()));
      waiting.push(resume);
    });
  } else active++;
  try {
    for (let attempt = 0; ; attempt++) {
      if (Date.now() >= deadline) throw timeout();
      try { return await requestJson(profile, keyValue, `${prefix}${path}`, deadline, budget, attempt < 2, peer); }
      catch (error) {
        if (!(error instanceof Retryable) || attempt >= 2) throw error;
        if (Date.now() + error.wait >= deadline) throw timeout();
        await delay(error.wait);
      }
    }
  } finally {
    const resume = waiting.shift();
    if (resume) resume();
    else active--;
  }
}

// Mutations deliberately bypass the read retry loop.
export async function sendMutation(profile: Profile, apiKey: string, path: string, mutation: Mutation): Promise<unknown> {
  return requestJson(profile, apiKey, `/proxy/network/integration${path}`, Date.now() + 10_000, readBudget(), false, undefined, mutation);
}

export async function sendInternalMutation(profile: Profile, keyValue: string, siteReference: string, subpath: string, mutation: Mutation, surface: InternalSurface = 'v1'): Promise<unknown> {
  return requestJson(profile, keyValue, internalPath(siteReference, surface, subpath), Date.now() + (mutation.timeoutMs ?? 10_000), readBudget(), false, undefined, mutation);
}

// Some internal lists are served only to a POST command. This changes nothing on the controller.
export async function queryInternal(profile: Profile, keyValue: string, siteReference: string, subpath: string, body: Record<string, unknown>, peer: PeerIdentity): Promise<unknown> {
  return sendInternalMutation(profile, keyValue, siteReference, subpath,
    { method: 'POST', body: JSON.stringify(body), status: 200, peer, beforeSend: async () => {} });
}

async function requestJson(profile: Profile, apiKey: string, path: string, expires: number, budget: ReadBudget, retry: boolean,
  identity?: PeerIdentity, mutation?: Mutation): Promise<unknown> {
  const origin = new URL(profile.origin);
  const hostname = origin.hostname.replace(/^\[|\]$/g, '');
  // No HTTP bytes or credentials are written until chain, name, validity and pin pass.
  const socket = connect({ host: profile.tls?.connectAddress ?? hostname, port: Number(origin.port || 443),
    ...(isIP(hostname) ? {} : { servername: hostname }), rejectUnauthorized: true,
    ...(profile.tls ? { ca: profile.tls.trustedCertificatePem } : {}),
  });
  const deadline = setTimeout(() => socket.destroy(new ToolError('TIMEOUT', 'API request exceeded its deadline.')), Math.max(0, expires - Date.now()));
  try {
    await new Promise<void>((resolve, reject) => {
      socket.once('error', reject);
      socket.once('secureConnect', () => {
        const peer = socket.getPeerCertificate();
        const nameError = checkServerIdentity(hostname, peer);
        if (!socket.authorized || nameError || (profile.tls && peer.fingerprint256?.replaceAll(':', '').toLowerCase() !== profile.tls.peerFingerprintSha256.toLowerCase())) {
          reject(new Error('TLS identity rejected'));
        } else {
          const observed = { leaf: peer.fingerprint256.replaceAll(':', '').toLowerCase(), address: socket.remoteAddress! };
          const expected = mutation?.peer ?? identity;
          if (expected && (mutation || expected.leaf) && (observed.leaf !== expected.leaf || observed.address !== expected.address)) {
            reject(new ToolError('WRITE_DRIFT', 'TLS identity or route changed since preview.'));
          } else {
            if (identity && !identity.leaf) Object.assign(identity, observed);
            resolve();
          }
        }
      });
    });
  } catch (error) {
    clearTimeout(deadline);
    socket.destroy();
    if (error instanceof ToolError) throw error;
    if (error instanceof Error && (['ECONNRESET', 'ECONNREFUSED', 'ETIMEDOUT', 'EPIPE'].includes((error as NodeJS.ErrnoException).code ?? '') || error.message === 'socket hang up')) {
      if (retry) throw new Retryable(100);
      throw new ToolError('TRANSPORT_FAILED', 'API request failed.');
    }
    throw new ToolError('TLS_REJECTED', 'TLS chain, validity, hostname or peer fingerprint verification failed.');
  }
  const agent = new Agent({ maxSockets: 1 });
  agent.createConnection = () => socket;
  try {
    if (mutation) await mutation.beforeSend();
    return await new Promise<unknown>((resolve, reject) => {
      let failedStatus: number | undefined;
      const failedRead = (error: unknown) => reject(failedStatus === undefined ? error : vendorFailure(failedStatus, '', apiKey, mutation, earlierSecrets(profile)));
      const call = request(new URL(path, origin), {
        method: mutation?.method ?? 'GET', agent,
        headers: { 'X-API-KEY': apiKey, Accept: 'application/json',
          ...(mutation?.body !== undefined ? { 'Content-Type': mutation.contentType ?? 'application/json', 'Content-Length': Buffer.byteLength(mutation.body) } : {}) },
      }, response => {
        const status = response.statusCode ?? 0;
        const failed = ![mutation?.status ?? 200].flat().includes(status);
        if (failed) {
          failedStatus = status;
          const after = response.headers['retry-after'];
          // Retry only bounded delta-seconds. Never follow redirects with credentials.
          const safeDelay = typeof after === 'string' && /^(0|1|2)$/.test(after) ? Number(after) * 1000 : undefined;
          if (retry && ((status === 429 && safeDelay !== undefined) || [502, 503, 504].includes(status))) {
            response.destroy();
            reject(new Retryable(status === 429 ? safeDelay! : 100));
            return;
          }
        }
        const chunks: Buffer[] = [];
        let size = 0;
        response.on('data', (chunk: Buffer) => {
          size += chunk.length;
          budget.bytes -= chunk.length;
          if (size > 1024 * 1024 || budget.bytes < 0) { response.destroy(); failedRead(new ToolError('READ_INCOMPLETE', 'API response exceeded its byte budget. Narrow the filter.')); }
          else chunks.push(chunk);
        });
        response.once('error', failedRead);
        response.once('end', () => {
          if (failed) { reject(vendorFailure(status, Buffer.concat(chunks).toString('utf8'), apiKey, mutation, earlierSecrets(profile))); return; }
          if (mutation?.bodyless || (mutation && (mutation.body === undefined || mutation.allowEmpty) && size === 0)) { resolve(null); return; }
          try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); } catch { reject(new ToolError('RESPONSE_INVALID', 'API response is not JSON.')); }
        });
      });
      call.once('error', failedRead);
      call.end(mutation?.body);
    });
  } catch (error) {
    if (error instanceof ToolError) throw error;
    if (retry) throw new Retryable(100);
    throw new ToolError('TRANSPORT_FAILED', 'API request failed.');
  } finally { clearTimeout(deadline); agent.destroy(); socket.destroy(); }
}
