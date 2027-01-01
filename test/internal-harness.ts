// A local stand-in controller for the internal API tests. Nothing here reaches a real controller.
import assert from 'node:assert/strict';
import { after, before } from 'node:test';
import type { TestContext } from 'node:test';
import { spawn, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { decode } from '@toon-format/toon';

const root = fileURLToPath(new URL('..', import.meta.url));
const bin = join(root, 'dist', 'bin.js');
export const siteUuid = '9361553d-e20d-45b8-a516-6948ab010011';
const envKeyName = 'UNIFI_AXI_TEST_INTERNAL_KEY';
const stubValue = 'synthetic-internal-value-999';

export type Row = Record<string, unknown>;
export interface Request { method: string; v2: boolean; subpath: string; body: Row | null; raw: Buffer }
export type Send = (status: number, payload?: unknown) => void;

export const outcome = (result: Row) => (result.write as Row).outcome;
export const errorCode = (result: Row) => (result.error as Row).code;

// Builds the command once per test file and holds the synthetic TLS identity of the stand-in.
export function internalHarness() {
  let temporary: string;
  let key: Buffer;
  let cert: string;
  let fingerprint: string;

  before(() => {
    const build = spawnSync('pnpm', ['build'], { cwd: root, encoding: 'utf8', timeout: 60_000 });
    assert.ifError(build.error);
    assert.equal(build.status, 0, `${build.stdout}\n${build.stderr}`);
    temporary = mkdtempSync(join(tmpdir(), 'unifi-internal-'));
    chmodSync(temporary, 0o700);
    const result = spawnSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', 'server.key', '-out', 'server.crt', '-days', '1', '-subj', '/CN=localhost',
      '-addext', 'subjectAltName=DNS:localhost'], { cwd: temporary, encoding: 'utf8' });
    assert.ifError(result.error);
    assert.equal(result.status, 0, result.stderr);
    key = readFileSync(join(temporary, 'server.key'));
    cert = readFileSync(join(temporary, 'server.crt'), 'utf8');
    fingerprint = new X509Certificate(cert).fingerprint256.replaceAll(':', '').toLowerCase();
  });

  after(() => {
    if (temporary) rmSync(temporary, { recursive: true, force: true });
  });

  // route answers every request below the internal prefix of the default site.
  return async function start(t: TestContext, route: (request: Request, send: Send) => void,
    options: { version?: string | undefined; hidden?: string[] } = {}) {
    const internalRequests: string[] = [];
    const server = createServer({ key, cert }, (request, response) => {
      const chunks: Buffer[] = [];
      request.on('data', (chunk: Buffer) => chunks.push(chunk));
      request.on('end', () => {
        const raw = Buffer.concat(chunks);
        const path = new URL(request.url!, 'https://localhost').pathname;
        const send: Send = (status, payload) => {
          if (status === 0) return void response.destroy();
          response.statusCode = status;
          response.setHeader('content-type', 'application/json');
          response.end(payload === undefined ? undefined : JSON.stringify(payload));
        };
        assert.equal(request.headers['x-api-key'], stubValue);
        if (path === '/proxy/network/integration/v1/info') return send(200, { applicationVersion: options.version ?? '11.1.61' });
        if (path === '/proxy/network/integration/v1/sites') {
          return send(200, { offset: 0, limit: 25, count: 1, totalCount: 1, data: [{ id: siteUuid, internalReference: 'default', name: 'Default' }] });
        }
        internalRequests.push(path);
        const v2 = path.startsWith('/proxy/network/v2/api/site/default/');
        const subpath = path.replace(v2 ? '/proxy/network/v2/api/site/default' : '/proxy/network/api/s/default', '');
        const json = request.headers['content-type'] === 'application/json';
        route({ method: request.method!, v2, subpath, body: json && raw.length ? JSON.parse(raw.toString('utf8')) as Row : null, raw }, send);
      });
    });

    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    t.after(() => server.close());
    const dir = mkdtempSync(join(temporary, 'case-'));
    chmodSync(dir, 0o700);
    const configPath = join(dir, 'config.json');
    mkdirSync(join(dir, 'journal'), { mode: 0o700 });
    const profile = {
      origin: `https://localhost:${(server.address() as AddressInfo).port}`,
      apiKey: { env: envKeyName },
      siteId: siteUuid,
      tls: { trustedCertificatePem: cert, peerFingerprintSha256: fingerprint, connectAddress: '127.0.0.1' },
    };
    function writeConfig(settings: Row = { internalApi: { enabled: true } }) {
      writeFileSync(configPath, JSON.stringify({ version: 1, defaultProfile: 'lab', profiles: { lab: { ...profile, ...settings } } }), { mode: 0o600 });
    }
    writeConfig();
    let files = 0;

    async function run(args: string[], expectedCode = 0, extraEnv: Record<string, string> = {}): Promise<Row> {
      const child = spawn(process.execPath, [bin, ...args], {
        cwd: dir,
        env: { ...process.env, HOME: dir, XDG_CONFIG_HOME: dir, XDG_STATE_HOME: dir, UNIFI_AXI_CONFIG: configPath,
          UNIFI_AXI_WRITE_LOG: join(dir, 'journal'), [envKeyName]: stubValue, ...extraEnv },
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 15_000,
      });
      let stdout = '', stderr = '';
      child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
      child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
      const [status] = await once(child, 'close');
      assert.equal(stderr, '', `${args.join(' ')}\n${stderr}`);
      assert.equal(status, expectedCode, `${args.join(' ')}\n${stdout}`);
      assert.equal(stdout.includes(stubValue), false, 'API key must be redacted');
      for (const value of options.hidden ?? []) assert.equal(stdout.includes(value), false, `${args.join(' ')} printed a hidden value`);
      return decode(stdout) as Row;
    }

    function file(content: string | Buffer): string {
      const path = join(dir, `file-${files++}`);
      writeFileSync(path, content, { mode: 0o600 });
      return path;
    }
    const body = (value: unknown): string[] => ['--body-file', file(JSON.stringify(value))];

    const preview = async (args: string[]): Promise<Row> => (await run(args)).preview as Row;
    const execute = (args: string[], confirmation: unknown, requestId: string) =>
      [...args, '--execute', '--confirm', String(confirmation), '--request-id', requestId];
    const apply = async (args: string[], requestId: string, expectedCode = 0): Promise<Row> =>
      run(execute(args, (await preview(args)).confirmation, requestId), expectedCode);

    return { internalRequests, writeConfig, run, file, body, preview, execute, apply };
  };
}
