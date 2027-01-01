import { homedir } from 'node:os';
import { isAbsolute, join, win32 } from 'node:path';
import { isIP } from 'node:net';
import { X509Certificate } from 'node:crypto';
import { namedOperations } from './internal-catalogue.js';
import { PrivateFiles } from './private-file.js';
import { Redactor, ToolError } from './security.js';
import contractHashes from './contract-versions.json' with { type: 'json' };

export type SecretRef = { env: string } | { file: string };
export interface InternalApiConfig {
  enabled: boolean;
  allowWrites?: boolean;
  operations?: string[];
}
export interface Profile {
  origin: string;
  apiKey: SecretRef;
  siteId?: string;
  apiContract?: string;
  showSecrets?: boolean;
  allowSecretExport?: boolean;
  tls?: { trustedCertificatePem: string; peerFingerprintSha256: string; connectAddress?: string };
  writes?: { allowWrites?: boolean; operations?: string[] };
  internalApi?: InternalApiConfig;
}
interface Config { version: 1; defaultProfile?: string; profiles: Record<string, Profile> }
export interface Selection { name: string; source: string; profile: Profile }
const enabled = (value: string | undefined) => /^(1|true)$/i.test(value ?? '');
export const hostedRun = (env = process.env) => env.UNIFI_AXI_HOSTED === '1';
export const secretHint = 'Set showSecrets: true in the profile, or UNIFI_AXI_SHOW_SECRETS=true for an environment profile, to show vendor secrets.';
export const exportHint = 'Set showSecrets: true (UNIFI_AXI_SHOW_SECRETS=true for an environment profile) or allowSecretExport: true in the profile to use --secret-output.';
// A hosted run without the showSecrets switch prints what it printed before the switch existed.
export function earlierSecrets(profile: Profile): boolean {
  return hostedRun() && profile.showSecrets === undefined;
}
export function secretsShown(profile: Profile): boolean {
  return profile.showSecrets === true;
}
// allowSecretExport permits private file export only and never shows values in ordinary output.
export function exportAllowed(profile: Profile): boolean {
  return profile.showSecrets === true || profile.allowSecretExport === true;
}
// Absent settings allow writes. Hosted runs keep the former default until the host passes a setting.
export function writeAllowed(profile: Profile, grants: string[]): boolean {
  const writes = profile.writes;
  if (enabled(process.env.UNIFI_AXI_READ_ONLY) || (writes?.allowWrites ?? !hostedRun()) !== true) return false;
  return writes?.operations === undefined || grants.every(grant => writes.operations!.includes(grant));
}
export function internalApiEnabled(profile: Profile): boolean {
  return profile.internalApi?.enabled === true;
}
// Internal settings fall back to the official writes setting, so one choice covers both surfaces.
export function internalWriteAllowed(profile: Profile, grants: string[]): boolean {
  const internal = profile.internalApi;
  if (enabled(process.env.UNIFI_AXI_READ_ONLY) || internal?.enabled !== true) return false;
  if (grants.some(grant => namedOperations.has(grant) && !internal.operations?.includes(grant))) return false;
  if (hostedRun()) return internal.allowWrites === true && Array.isArray(internal.operations) &&
    grants.every(grant => internal.operations!.includes(grant));
  if ((internal.allowWrites ?? profile.writes?.allowWrites ?? true) !== true) return false;
  const operations = internal.operations ?? (internal.allowWrites === undefined ? profile.writes?.operations : undefined);
  return operations === undefined || grants.every(grant => operations.includes(grant));
}
const profileName = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const fields = ['origin', 'apiKey', 'siteId', 'apiContract', 'showSecrets', 'allowSecretExport', 'tls', 'writes', 'internalApi'];

function invalid(message: string): never { throw new ToolError('CONFIG_INVALID', message); }
function object(value: unknown, keys: string[], label: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !keys.includes(key))) invalid(`Invalid ${label} object or unknown field.`);
  return value as Record<string, unknown>;
}
function json(text: string): unknown {
  try { return JSON.parse(text.replace(/^\uFEFF/, '')); } catch { return invalid('Invalid configuration JSON.'); }
}

export function validateProfile(value: unknown, platform = process.platform): Profile {
  const data = object(value, fields, 'profile');
  if (typeof data.origin !== 'string') invalid('origin must be an HTTPS origin.');
  let origin: URL;
  try { origin = new URL(data.origin); } catch { return invalid('origin must be an HTTPS origin.'); }
  if (origin.protocol !== 'https:' || origin.username || origin.password || origin.pathname !== '/' || origin.search || origin.hash ||
      !/^https:\/\/[^/?#]+\/?$/.test(data.origin)) invalid('origin must be an HTTPS origin without user information, path, query or fragment.');
  const ref = object(data.apiKey === undefined ? { env: 'UNIFI_AXI_API_KEY' } : data.apiKey, ['env', 'file'], 'apiKey SecretRef');
  if (Object.keys(ref).length !== 1) invalid('apiKey must be exactly one env or file SecretRef.');
  if ('env' in ref) {
    if (typeof ref.env !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(ref.env)) invalid('Invalid apiKey environment reference.');
  } else if (typeof ref.file !== 'string' || (platform === 'win32' ? !/^[A-Za-z]:[\\/]/.test(ref.file) || !win32.isAbsolute(ref.file) : !isAbsolute(ref.file))) {
    invalid('apiKey file must be an absolute local path; Windows UNC and device paths are refused.');
  }
  if (data.siteId !== undefined && (typeof data.siteId !== 'string' || !data.siteId)) invalid('siteId must be a nonempty string.');
  if (data.apiContract !== undefined && (typeof data.apiContract !== 'string' || !Object.hasOwn(contractHashes, data.apiContract))) invalid('Unsupported apiContract.');
  for (const field of ['showSecrets', 'allowSecretExport']) {
    if (data[field] !== undefined && typeof data[field] !== 'boolean') invalid(`${field} must be a boolean.`);
  }
  if (data.writes !== undefined) {
    const writes = object(data.writes, ['allowWrites', 'operations'], 'writes');
    if ((writes.allowWrites !== undefined && typeof writes.allowWrites !== 'boolean') || (writes.operations !== undefined && (!Array.isArray(writes.operations) ||
        writes.operations.some(op => typeof op !== 'string' || !/^(?:OP-\d{3}|[A-Za-z][A-Za-z0-9]*(?::[A-Z][A-Z0-9_]*)?)$/.test(op))))) {
      invalid('writes.allowWrites must be a boolean and writes.operations an array of exact vendor operation or variant IDs.');
    }
  }
  if (data.internalApi !== undefined) {
    const internalApi = object(data.internalApi, ['enabled', 'allowWrites', 'operations'], 'internalApi');
    if (typeof internalApi.enabled !== 'boolean') invalid('internalApi requires a boolean enabled flag.');
    if (internalApi.allowWrites !== undefined && typeof internalApi.allowWrites !== 'boolean') invalid('internalApi.allowWrites must be a boolean.');
    if (internalApi.operations !== undefined && (!Array.isArray(internalApi.operations) ||
        internalApi.operations.some(op => typeof op !== 'string' || !/^(?:INT-\d{3}|[A-Za-z][A-Za-z0-9]*(?::[A-Z][A-Z0-9_]*)?)$/.test(op)))) {
      invalid('internalApi.operations must be an array of exact internal operation IDs.');
    }
  }
  if (data.tls !== undefined) {
    const tls = object(data.tls, ['trustedCertificatePem', 'peerFingerprintSha256', 'connectAddress'], 'tls');
    if (typeof tls.trustedCertificatePem !== 'string' || typeof tls.peerFingerprintSha256 !== 'string' ||
        !/^[a-fA-F0-9]{64}$/.test(tls.peerFingerprintSha256) ||
        !/^\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\s*$/.test(tls.trustedCertificatePem)) invalid('tls requires one public certificate and a SHA-256 fingerprint.');
    let certificate: X509Certificate;
    try { certificate = new X509Certificate(tls.trustedCertificatePem); } catch { return invalid('Invalid TLS certificate.'); }
    if (certificate.fingerprint256.replaceAll(':', '').toLowerCase() !== tls.peerFingerprintSha256.toLowerCase()) invalid('TLS certificate fingerprint does not match.');
    if (tls.connectAddress !== undefined && (typeof tls.connectAddress !== 'string' || !isIP(tls.connectAddress))) invalid('tls.connectAddress must be an IP address.');
  }
  return { ...data, origin: origin.origin, apiKey: ref } as unknown as Profile;
}

export function configPath(explicit?: string, env = process.env, platform = process.platform): string {
  const supplied = explicit ?? env.UNIFI_AXI_CONFIG;
  if (supplied) {
    if (!isAbsolute(supplied)) invalid('Configuration path must be absolute.');
    return supplied;
  }
  if (platform === 'win32') {
    if (!env.APPDATA || !win32.isAbsolute(env.APPDATA)) invalid('APPDATA must be an absolute path.');
    return win32.join(env.APPDATA, 'unifi-axi', 'config.json');
  }
  return join(env.XDG_CONFIG_HOME && isAbsolute(env.XDG_CONFIG_HOME) ? env.XDG_CONFIG_HOME : join(homedir(), '.config'), 'unifi-axi', 'config.json');
}

export class Profiles {
  constructor(readonly path: string, private readonly files = new PrivateFiles(), private readonly env = process.env) {}

  private async load(): Promise<Config> {
    let text: string;
    try { text = await this.files.read(this.path); } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { version: 1, profiles: {} };
      throw error;
    }
    const data = object(json(text), ['version', 'defaultProfile', 'profiles'], 'config');
    if (data.version !== 1) invalid('Configuration version must be 1.');
    if (!data.profiles || typeof data.profiles !== 'object' || Array.isArray(data.profiles)) invalid('profiles must be an object.');
    const profiles = Object.fromEntries(Object.entries(data.profiles).map(([name, profile]) => {
      if (!profileName.test(name)) invalid('Invalid profile name.');
      return [name, validateProfile(profile)];
    }));
    if (data.defaultProfile !== undefined && (typeof data.defaultProfile !== 'string' || !Object.hasOwn(profiles, data.defaultProfile))) invalid('defaultProfile must name an existing profile.');
    return { version: 1, profiles, ...(data.defaultProfile !== undefined ? { defaultProfile: data.defaultProfile as string } : {}) };
  }

  async list(): Promise<string[]> { return Object.keys((await this.load()).profiles); }

  async select(explicit?: string): Promise<Selection> {
    for (const name of ['UNIFI_AXI_READ_ONLY', 'UNIFI_AXI_SHOW_SECRETS']) {
      const value = this.env[name];
      if (value !== undefined && !/^(1|0|true|false)$/i.test(value)) invalid(`${name} must be 1, 0, true or false.`);
    }
    const named = explicit ?? this.env.UNIFI_AXI_PROFILE;
    // Named file profiles never inspect competing environment profile fields.
    if (named !== undefined) {
      const config = await this.load();
      if (!Object.hasOwn(config.profiles, named)) throw new ToolError('PROFILE_NOT_FOUND', 'Selected profile does not exist.');
      return { name: named, source: 'file', profile: config.profiles[named]! };
    }
    const names = ['ORIGIN', 'API_KEY', 'SITE_ID', 'API_CONTRACT', 'TLS', 'WRITES', 'INTERNAL_API'];
    if (names.some(name => this.env[`UNIFI_AXI_${name}`] !== undefined)) {
      if (!this.env.UNIFI_AXI_ORIGIN || !this.env.UNIFI_AXI_API_KEY) invalid('Partial environment profile: origin and API key are required.');
      const profile: Record<string, unknown> = { origin: this.env.UNIFI_AXI_ORIGIN };
      for (const [field, name] of [['siteId', 'SITE_ID'], ['apiContract', 'API_CONTRACT'], ['tls', 'TLS'], ['writes', 'WRITES'], ['internalApi', 'INTERNAL_API']]) {
        const value = this.env[`UNIFI_AXI_${name}`];
        if (value !== undefined) profile[field!] = ['tls', 'writes', 'internalApi'].includes(field!) ? json(value) : value;
      }
      if (this.env.UNIFI_AXI_SHOW_SECRETS !== undefined) profile.showSecrets = enabled(this.env.UNIFI_AXI_SHOW_SECRETS);
      return { name: 'env', source: 'environment', profile: validateProfile(profile) };
    }
    const config = await this.load();
    const name = config.defaultProfile ?? (Object.keys(config.profiles).length === 1 ? Object.keys(config.profiles)[0] : undefined);
    if (!name) throw new ToolError(Object.keys(config.profiles).length ? 'PROFILE_AMBIGUOUS' : 'PROFILE_REQUIRED', 'Select a profile with --profile or configure a complete environment profile.');
    return { name, source: 'file', profile: config.profiles[name]! };
  }

  async secret(profile: Profile, redactor: Redactor): Promise<string> {
    let value: string | undefined;
    if ('env' in profile.apiKey) value = this.env[profile.apiKey.env];
    else {
      try { value = (await this.files.read(profile.apiKey.file, true)).replace(/^\uFEFF/, '').trimEnd(); } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      }
    }
    if (!value) throw new ToolError('AUTH_REQUIRED', 'Selected profile has no available API key.');
    redactor.register(value);
    if (/[^\t\x20-\x7e\x80-\xff]/.test(value)) invalid('API key cannot be used as an HTTP header.');
    return value;
  }

  async configure(name: string, input: string): Promise<void> {
    if (!profileName.test(name)) invalid('Invalid profile name.');
    const profile = validateProfile(json(await this.files.read(input)));
    const config = await this.load();
    config.profiles[name] = profile;
    await this.files.write(this.path, `${JSON.stringify(config, null, 2)}\n`);
  }
}
