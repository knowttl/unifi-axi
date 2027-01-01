import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { encode } from '@toon-format/toon';
import { catalogue, readOperations, requireOperationContract, parameterFlag, description, guidance, examplesFor, type Operation, type Parameter } from './catalogue.js';
import { Profiles, configPath, earlierSecrets, exportAllowed, exportHint, secretHint, secretsShown } from './profiles.js';
import { Redactor, ToolError } from './security.js';
import { application, sites, selectSite } from './application.js';
import { readOperation } from './reads.js';
import { setup } from './integrations.js';
import { foundationWrites, inspectWrite, writeOperation } from './writes.js';
import { exportResponse, secretReads } from './secret-output.js';
import { UpstreamError } from './transport.js';
import { contractValidator } from './validation.js';
import { findInternalOperation, internalCatalogue, internalExamplesFor, internalReadOperations, internalWriteOperations, type InternalOperation } from './internal-catalogue.js';
import { internalOptInHelp, readInternalOperation, writeInternalOperation } from './internal-api.js';
import type { SchemaProperty } from './internal-context.js';
import { settingsSchema } from './internal-settings.js';

const auxiliary = [
  { command: 'commands', summary: 'List all documented vendor commands', status: 'implemented', effect: 'read' },
  { command: 'doctor', summary: 'Check protected credentials, TLS and the Network application version', status: 'implemented', effect: 'read' },
  ...['auth status', 'profile list', 'profile configure', 'config path']
    .map(command => ({ command, summary: 'Manage protected credential references offline', status: 'implemented',
      effect: command === 'profile configure' ? 'write' : 'read' })),
  { command: 'setup', summary: 'Preview or install directory-scoped session context', status: 'implemented', effect: 'write' },
  { command: 'write show', summary: 'Show durable write ownership using controller reads only', status: 'implemented', effect: 'read' },
  { command: 'write reconcile', summary: 'Reconcile durable write ownership using controller reads and record the observation in the local journal', status: 'implemented', effect: 'read' },
];
// A preview always hides secrets, because it holds the caller's own values or the current state.
// An executed result follows showSecrets. The caller's own input is never echoed in it.
function writeOutput(redactor: Redactor, result: object, executed: boolean): string {
  const payload = redactor.payload(result) as Record<string, unknown>;
  if (executed && redactor.vendorSecretsHidden) payload.secrets = { hidden: true, help: secretHint };
  return redactor.text(encode(payload as Parameters<typeof encode>[0]));
}

// Commands that reach the controller are labelled by their effect on it, so write reconcile is a read although it updates the local journal.
// setup and profile configure only change local files and are labelled write.
export const localCommands = auxiliary.map(({ command, effect }) => ({ command, effect, apiSurface: 'local' }));

interface Flag {
  name: string;
  type: string;
  required: boolean;
  default?: unknown;
  schema?: Parameter['schema'];
}

function flagsFor(operation?: Operation, internalOp?: InternalOperation): Flag[] {
  const flags: Flag[] = [{ name: 'help', type: 'switch', required: false }];
  if (internalOp) {
    flags.push({ name: 'profile', type: 'string', required: false }, { name: 'config', type: 'string', required: false });
    for (const flag of internalOp.flags) {
      flags.push({ name: flag.name, type: flag.type, required: flag.required, default: flag.default, ...(flag.schema ? { schema: flag.schema } : {}) });
    }
    if (internalOp.effect === 'read') flags.push({ name: 'full', type: 'switch', required: false });
    if (internalOp.effect === 'write') {
      flags.push({ name: 'execute', type: 'switch', required: false },
        { name: 'confirm', type: 'string', required: false }, { name: 'request-id', type: 'string', required: false });
    }
    return flags;
  }
  if (!operation) return flags;
  flags.push({ name: 'profile', type: 'string', required: false }, { name: 'config', type: 'string', required: false });
  if (secretReads.has(operation.id) || ['OP-045', 'OP-070', 'OP-073', 'OP-078'].includes(operation.id)) flags.push({ name: 'secret-output', type: 'string', required: false });
  for (const parameter of operation.contracts[0]!.parameters) {
    flags.push({ name: parameterFlag(parameter.name), type: parameter.schema.type ?? 'string',
      required: parameter.name !== 'siteId' && (parameter.required ?? false), default: parameter.schema.default, schema: parameter.schema });
  }
  if (operation.contracts.some(contract => contract.requestBody)) {
    flags.push({ name: 'body-file', type: 'string', required: false });
  }
  if (operation.effect === 'write') {
    flags.push({ name: 'execute', type: 'switch', required: false },
      { name: 'confirm', type: 'string', required: false }, { name: 'request-id', type: 'string', required: false });
  }
  return flags;
}

// A required field is needed only when the command creates a record.
function bodyFields(operation: InternalOperation): { name: string; type: string; required: boolean; values: string | null }[] {
  const schema = settingsSchema(operation.versions[0]!, operation.bodySchema!);
  const required = operation.action === 'create' ? schema.createRequired ?? [] : [];
  const shape = (field: SchemaProperty): string | null => {
    if (field.enum) return field.enum.join('|');
    if (field.properties) return `{${Object.entries(field.properties).map(([key, child]) => child.enum ? `${key}: ${child.enum.join('|')}` : key).join(', ')}}`;
    const items = field.items && shape(field.items);
    return items ? `[${items}]` : null;
  };
  return Object.entries(schema.properties!).map(([name, field]) => ({
    name, type: field.type ?? 'object', required: required.includes(name), values: shape(field),
  }));
}

function output(value: Parameters<typeof encode>[0], code = 0): number {
  console.log(encode(value));
  return code;
}

function usage(code: string, message: string, flags: Flag[]): number {
  return output({ error: { code, message }, help: [`Valid flags: ${flags.map(flag => `--${flag.name}`).join(', ')}`] }, 2);
}

export async function main(args: string[]): Promise<number> {
  const firstFlag = args.findIndex(arg => arg.startsWith('-'));
  const words = firstFlag < 0 ? args : args.slice(0, firstFlag);
  const command = words.join(' ');
  const operation = catalogue.find(entry => entry.command === command);
  const internalOp = findInternalOperation(command);
  const extra = auxiliary.find(entry => entry.command === command);
  const children = [...catalogue, ...internalCatalogue, ...auxiliary].filter(entry => entry.command.startsWith(`${command} `));
  if (command && !operation && !internalOp && !extra && children.length === 0) {
    return output({ error: { code: 'UNKNOWN_COMMAND', message: 'Unknown command.' }, help: ['unifi-axi commands', 'unifi-axi --help'] }, 2);
  }
  const flags = flagsFor(operation, internalOp);
  if (['', 'doctor', 'auth status', 'profile list', 'profile configure', 'config path', 'write show', 'write reconcile'].includes(command)) {
    flags.push({ name: 'config', type: 'string', required: false }, { name: 'profile', type: 'string', required: false });
  }
  if (['', 'site list'].includes(command)) flags.push({ name: 'site', type: 'string', required: false });
  if (['', 'doctor'].includes(command) || operation?.effect === 'read') flags.push({ name: 'full', type: 'switch', required: false });
  if (command === 'profile configure') flags.push({ name: 'file', type: 'string', required: true });
  if (command === 'setup') flags.push(...['app', 'directory', 'profile', 'config', 'confirm']
    .map(name => ({ name, type: 'string', required: ['app', 'directory', 'profile'].includes(name) })),
  { name: 'execute', type: 'switch', required: false });
  if (['write show', 'write reconcile'].includes(command)) flags.push({ name: 'request-id', type: 'string', required: true });
  const seen = new Set<string>();
  const values: Record<string, string> = {};
  const tokens = firstFlag < 0 ? [] : args.slice(firstFlag);
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index]!;
    if (!token.startsWith('--')) return usage('INVALID_ARGUMENT', 'Unexpected argument. Use the named command and documented flags.', flags);
    const equals = token.indexOf('=');
    const name = token.slice(2, equals < 0 ? undefined : equals);
    const flag = flags.find(flag => flag.name === name);
    if (!flag) return usage('UNKNOWN_FLAG', 'Unknown flag. Use only the documented flags.', flags);
    if (seen.has(name)) return usage('DUPLICATE_FLAG', `Flag --${name} may appear only once.`, flags);
    seen.add(name);
    if (flag.type === 'switch') {
      if (equals >= 0) return usage('INVALID_ARGUMENT', `Flag --${name} takes no value.`, flags);
      continue;
    }
    const value = equals >= 0 ? token.slice(equals + 1) : tokens[++index];
    if (!value || value.startsWith('--')) return usage('INVALID_ARGUMENT', `Flag --${name} requires a value.`, flags);
    values[name] = value;
    if (flag.type === 'integer' || flag.type === 'number') {
      const number = Number(value);
      if (!Number.isFinite(number) || (flag.type === 'integer' && !Number.isInteger(number)) ||
        (flag.schema?.minimum !== undefined && number < flag.schema.minimum) ||
        (flag.schema?.maximum !== undefined && number > flag.schema.maximum)) {
        return usage('INVALID_ARGUMENT', `Flag --${name} requires a valid ${flag.type} within its documented bounds.`, flags);
      }
    }
    if (flag.type === 'boolean' && !['true', 'false'].includes(value)) {
      return usage('INVALID_ARGUMENT', `Flag --${name} requires true or false.`, flags);
    }
  }

  if (seen.has('help')) {
    if (internalOp) {
      return output({
        command,
        summary: internalOp.summary,
        status: internalOp.status,
        apiSurface: internalOp.apiSurface,
        unofficial: true,
        effect: internalOp.effect,
        method: internalOp.method,
        path: internalOp.path,
        versions: [...internalOp.versions],
        optIn: `The internal API is an unofficial controller surface and stays off by default. ${internalOptInHelp} Writes then follow the profile write setting.`,
        ...(internalOp.named ? { namedOperation: `This change is hard to undo. Execution also needs "${internalOp.operationName}" in internalApi.operations.` } : {}),
        permission: 'The controller decides what the API key may do. The profile can restrict writes further.',
        output: internalOp.effect === 'write'
          ? 'Preview by default. Execution requires the internal API opt-in, a matching confirmation and a stable request ID. UNIFI_AXI_READ_ONLY, a profile write restriction, or hosted execution without internalApi.allowWrites: true and an internalApi.operations list refuses it.'
          : 'Validated internal API read data with explicit apiSurface: internal and unofficial: true metadata.',
        ...(internalOp.requiresBodyFile ? {
          bodyFile: `JSON request bodies must be owner-only files (chmod 600 on POSIX; protected ACL on Windows). ${internalOp.bodySchema
            ? 'Only the listed bodyFields are accepted.'
            : 'Only mac, fixed_ip and network_id are accepted; writes change only reservation fields.'}`,
        } : {}),
        ...(internalOp.bodySchema ? { bodyFields: bodyFields(internalOp) } : {}),
        flags: flags.map(({ name, type, required, default: fallback }) => ({
          name: `--${name}`, type, required, default: fallback ?? null,
        })),
        examples: internalExamplesFor(internalOp),
      });
    }
    if (operation) {
      return output({ command, summary: operation.summary, status: operation.status,
        effect: operation.effect, method: operation.method, path: operation.path,
        versions: operation.contracts.map(contract => contract.version),
        permission: 'The controller decides what the API key may do. The profile can restrict writes further.',
        output: foundationWrites.has(operation.id) ? 'Preview by default. Execution requires a matching confirmation and a stable request ID. UNIFI_AXI_READ_ONLY, a profile write restriction, or hosted execution without writes.allowWrites: true refuses it.' : operation.status === 'implemented' ? 'Validated read data with actual Network version and selected contract.' : 'No vendor output until implemented. This operation fails before network access.',
        ...(flags.some(flag => flag.name === 'secret-output') ? { secrets: operation.effect === 'read' ?
          `Vendor secrets appear as [REDACTED]. ${secretHint} --secret-output <absolute-path> writes them to a new private file.` :
          'The preview always hides secrets. The receipt holds no secrets. --secret-output <absolute-path> writes them to a new private file.' } : {}),
        ...(operation.contracts.some(contract => contract.requestBody) ? {
          bodyFile: 'JSON request bodies must be owner-only files (chmod 600 on POSIX; protected ACL on Windows).',
          requestBody: operation.contracts.map(contract => ({
            version: contract.version, contract: `evidence/sources/network-${contract.version}-openapi.json`,
            schema: (contract.requestBody as { content: { 'application/json': { schema: { $ref: string } } } }).content['application/json'].schema.$ref,
            shape: contractValidator(contract.version).requestFields(
              `#/paths/${operation.path.replaceAll('~', '~0').replaceAll('/', '~1')}/${operation.method.toLowerCase()}/requestBody/content/application~1json/schema`),
          })),
        } : {}),
        flags: flags.map(({ name, type, required, default: fallback }) => ({
          name: `--${name}`, type, required, default: fallback ?? null,
        })), examples: examplesFor(operation) });
    }
    return output({ command: command || 'unifi-axi', description, ...(command === '' ? { guidance } : {}),
      ...(extra ? { summary: extra.summary, status: extra.status } : {}),
      flags: flags.map(flag => `--${flag.name}${flag.type === 'switch' ? '' : ' <value>'}`),
      commands: command ? children.map(({ command, status }) => ({ command, status })) :
        [...auxiliary, ...catalogue, ...internalCatalogue].map(({ command, status }) => ({ command, status })),
      examples: command === 'setup' ? ['unifi-axi setup --app claude --directory <absolute-path> --profile <name>',
        'unifi-axi setup --app claude --directory <absolute-path> --profile <name> --execute --confirm <digest>'] : command === 'doctor' ? ['unifi-axi doctor', 'unifi-axi doctor --profile <name>', 'unifi-axi doctor --config <absolute-path>'] :
        ['unifi-axi commands', 'unifi-axi info --help', 'unifi-axi auth status'] });
  }
  if (command === 'commands') {
    return output({ count: catalogue.length + internalCatalogue.length, commands: [
      ...catalogue.map(({ id, command, effect, status, contracts }) => ({
        id, command, effect, status, versions: contracts.map(contract => contract.version), apiSurface: 'official',
      })),
      ...internalCatalogue.map(({ id, command, effect, status, versions }) => ({
        id, command, effect, status, versions: [...versions], apiSurface: 'internal', unofficial: true,
      })),
    ],
    help: ['unifi-axi info --help', 'unifi-axi site list --help', 'Internal commands need internalApi.enabled: true in the selected profile'] });
  }
  if (command === 'setup') {
    try {
      if (process.env.UNIFI_AXI_HOSTED === '1') throw new ToolError('HOSTED_DENIED', 'Session integration setup is unavailable in hosted execution.');
      values.config = configPath(values.config);
      if (!values.profile) return usage('INVALID_ARGUMENT', 'setup requires an explicit --profile.', flags);
      const selected = await new Profiles(configPath(values.config)).select(values.profile);
      if (selected.source !== 'file') throw new ToolError('PROFILE_REQUIRED', 'Setup requires a named file-backed profile.');
      return output(await setup(values, seen.has('execute')));
    } catch (error) {
      return output({ error: { code: error instanceof ToolError ? error.code : 'SETUP_INVALID',
        message: error instanceof ToolError ? error.message : 'Unable to read or update the selected integration configuration.' },
      help: ['unifi-axi setup --help'] }, 1);
    }
  }
  if ((operation && (readOperations.has(operation.id) || foundationWrites.has(operation.id))) || internalOp || ['write show', 'write reconcile'].includes(command)) {
    const missing = flags.find(flag => flag.required && flag.name !== 'site' && !values[flag.name]);
    if (missing) return usage('INVALID_ARGUMENT', `--${missing.name} is required.`, flags);
  }
  if (internalOp && internalWriteOperations.has(internalOp.id)) {
    const redactor = new Redactor();
    try {
      const profiles = new Profiles(configPath(values.config));
      if (seen.has('execute')) {
        const { profile } = await profiles.select(values.profile);
        if (secretsShown(profile)) redactor.showVendorSecrets();
        if (earlierSecrets(profile)) redactor.keepEarlierNotice();
      }
      const result = await writeInternalOperation(profiles, values.profile, redactor, internalOp, values, seen.has('execute'));
      console.log(writeOutput(redactor, result, seen.has('execute')));
      return 'error' in result ? 1 : 0;
    } catch (error) {
      const known = error instanceof ToolError;
      const help = known && error.code === 'INTERNAL_API_DISABLED'
        ? [internalOptInHelp, `unifi-axi ${command} --help`]
        : error instanceof UpstreamError
          ? [`unifi-axi ${command} --help`]
          : undefined;
      console.log(redactor.text(encode(redactor.payload({
        apiSurface: 'internal',
        unofficial: true,
        error: {
          code: known ? error.code : 'WRITE_FAILED',
          message: known ? error.message : 'Unable to persist or inspect private write ownership. No automatic retry is permitted.',
        },
        ...(error instanceof UpstreamError ? { upstream: error.upstream } : {}),
        ...(help ? { help } : {}),
      }) as Parameters<typeof encode>[0])));
      return 1;
    }
  }
  if (internalOp && internalReadOperations.has(internalOp.id)) {
    const redactor = new Redactor();
    try {
      const profiles = new Profiles(configPath(values.config));
      const { profile } = await profiles.select(values.profile);
      if (secretsShown(profile)) redactor.showVendorSecrets();
      if (earlierSecrets(profile)) redactor.keepEarlierNotice();
      const result = await readInternalOperation(profiles, values.profile, redactor, internalOp, values, seen);
      const truncated: { path: string; originalSize: number }[] = [];
      const bound = (item: unknown, path: string): unknown => {
        if (typeof item === 'string' && item.length > 1000 && !seen.has('full')) {
          truncated.push({ path, originalSize: item.length });
          return `${item.slice(0, 1000)}...`;
        }
        if (Array.isArray(item)) return item.map((entry, index) => bound(entry, `${path}/${index}`));
        if (item && typeof item === 'object') return Object.fromEntries(Object.entries(item).map(([key, entry]) => [key, bound(entry, `${path}/${key}`)]));
        return item;
      };
      const payload = bound(redactor.payload(result), '') as Record<string, unknown>;
      if (redactor.vendorSecretsHidden) payload.secrets = { hidden: true, help: secretHint };
      if (truncated.length) {
        const quote = (value: string) => /^[\w./:-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`;
        payload.textTruncation = {
          fields: truncated,
          fullCommand: `unifi-axi ${args.map(quote).join(' ')} --full`.replace('  ', ' '),
        };
      }
      console.log(redactor.text(encode(payload as Parameters<typeof encode>[0])));
      return 0;
    } catch (error) {
      const known = error instanceof ToolError;
      console.log(redactor.text(encode(redactor.payload({
        apiSurface: 'internal',
        unofficial: true,
        error: {
          code: known ? error.code : 'CONFIG_INVALID',
          message: known ? error.message : 'Unable to execute internal API read.',
        },
        ...(error instanceof UpstreamError ? { upstream: error.upstream } : {}),
        help: known && error.code === 'INTERNAL_API_DISABLED'
          ? [internalOptInHelp, `unifi-axi ${command} --help`]
          : [`unifi-axi ${command} --help`],
      }) as Parameters<typeof encode>[0])));
      return 1;
    }
  }
  if ((operation && foundationWrites.has(operation.id)) || ['write show', 'write reconcile'].includes(command)) {
    const redactor = new Redactor();
    try {
      const profiles = new Profiles(configPath(values.config));
      const executed = !operation || seen.has('execute');
      if (executed) {
        const { profile } = await profiles.select(values.profile);
        if (secretsShown(profile)) redactor.showVendorSecrets();
        if (earlierSecrets(profile)) redactor.keepEarlierNotice();
      }
      const result = operation ? await writeOperation(profiles, values.profile, redactor, operation, values, seen.has('execute')) :
        await inspectWrite(profiles, values.profile, redactor, values['request-id']!, command === 'write reconcile');
      console.log(writeOutput(redactor, result, executed));
      return 'error' in result ? 1 : 0;
    } catch (error) {
      const known = error instanceof ToolError;
      console.log(redactor.text(encode({ error: { code: known ? error.code : 'WRITE_FAILED',
        message: known ? error.message : 'Unable to persist or inspect private write ownership. No automatic retry is permitted.' },
        ...(error instanceof UpstreamError ? { upstream: error.upstream, help: [`unifi-axi ${command} --help`] } : {}) })));
      return 1;
    }
  }
  if (['', 'doctor', 'auth status', 'profile list', 'profile configure', 'config path', 'info', 'site list'].includes(command) || (operation && readOperations.has(operation.id))) {
    const redactor = new Redactor();
    let api: Awaited<ReturnType<typeof application>>['api'] | undefined;
    const executable = resolve(process.argv[1]!);
    const home = homedir();
    const identity = command === '' ? {
      bin: executable.startsWith(`${home}/`) || executable.startsWith(`${home}\\`) ? `~${executable.slice(home.length)}` : executable,
      description,
    } : {};
    const quote = (value: string) => /^[\w./:-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`;
    let profileContext = values.profile ? ` --profile ${quote(values.profile)}` : '';
    const configContext = values.config ? ` --config ${quote(values.config)}` : '';
    try {
      if (values['secret-output'] && process.env.UNIFI_AXI_HOSTED === '1') throw new ToolError('HOSTED_DENIED', 'Local secret export is unavailable in hosted execution.');
      const path = configPath(values.config);
      const profiles = new Profiles(path);
      if (command === 'config path') return output({ config: { path } });
      if (command === 'profile list') return output({ profiles: await profiles.list() });
      if (command === 'profile configure') {
        if (!values.profile || !values.file) return usage('INVALID_ARGUMENT', 'profile configure requires --profile and --file.', flags);
        await profiles.configure(values.profile, values.file);
        return output({ profile: { name: values.profile, configured: true }, config: { path } });
      }
      const selected = await profiles.select(values.profile);
      if (selected.source === 'file') profileContext = ` --profile ${quote(selected.name)}`;
      const shown = secretsShown(selected.profile);
      if (values['secret-output'] && !exportAllowed(selected.profile)) throw new ToolError('SECRET_EXPORT_DENIED', exportHint);
      if (shown) redactor.showVendorSecrets();
      if (earlierSecrets(selected.profile)) redactor.keepEarlierNotice();
      const secret = await profiles.secret(selected.profile, redactor);
      if (command === 'auth status') {
        const ref = selected.profile.apiKey;
        console.log(redactor.text(encode({ auth: { status: 'configured', profile: selected.name, origin: selected.profile.origin,
          source: selected.source, secretSource: 'env' in ref ? `env:${ref.env}` : `file:${ref.file}` } })));
        return 0;
      }
      const result = await application(selected.profile, secret);
      if (command === '') result.information = Object.fromEntries(Object.entries(result.information)
        .filter(([key]) => ['applicationVersion', 'siteManagerVersion'].includes(key)));
      api = result.api;
      const emit = (value: Record<string, unknown>, code = 0) => {
        const truncated: { path: string; originalSize: number }[] = [];
        const bound = (item: unknown, path: string): unknown => {
          if (typeof item === 'string' && item.length > 1000 && !seen.has('full')) {
            truncated.push({ path, originalSize: item.length });
            return `${item.slice(0, 1000)}...`;
          }
          if (Array.isArray(item)) return item.map((entry, index) => bound(entry, `${path}/${index}`));
          if (item && typeof item === 'object') return Object.fromEntries(Object.entries(item).map(([key, entry]) => [key, bound(entry, `${path}/${key}`)]));
          return item;
        };
        const payload = bound(redactor.payload({ ...identity, ...value }), '') as Record<string, unknown>;
        if (redactor.vendorSecretsHidden) payload.secrets = { hidden: true, help: secretHint };
        if (truncated.length) payload.textTruncation = { fields: truncated,
          fullCommand: `unifi-axi ${args.map(quote).join(' ')} --full`.replace('  ', ' ') };
        console.log(redactor.text(encode(payload as Parameters<typeof encode>[0])));
        return code;
      };
      if (!result.api.contract) return emit({ ...result,
        error: { code: 'UNVERIFIED_API_VERSION', message: 'Unknown Network application version. Select a shipped apiContract in the profile for read-only investigation.' } }, 1);
      if (command === 'info' || command === 'doctor') return emit({ ...result,
        ...(command === 'doctor' ? { doctor: { credentials: 'resolved', tls: 'verified', application: 'accessible' } } : {}) });
      if (operation && readOperations.has(operation.id)) {
        requireOperationContract(operation, result.api.contract);
        const inputs = { ...values };
        if (operation.path.includes('{siteId}') && !inputs.site) {
          inputs.site = selected.profile.siteId ?? selectSite((await sites(selected.profile, secret, {}, result.api.contract)).sites);
        }
        if (values['secret-output']) return emit(await exportResponse(selected.profile, secret, operation, inputs, result.api.contract, redactor));
        return emit({ api, ...(inputs.site ? { selectedSite: inputs.site } : {}),
          ...await readOperation(selected.profile, secret, operation, inputs, result.api.contract, undefined, shown) });
      }
      const listing = await sites(selected.profile, secret, values, result.api.contract, command === '');
      if (command === '') listing.sites = listing.sites.map(({ id, internalReference, name }) => ({ id, internalReference, name }));
      const requested = values.site ?? selected.profile.siteId;
      const context = `${profileContext}${configContext}`;
      if (listing.truncation) listing.truncation.fullCommand = `unifi-axi site list${context}`;
      let siteId: string | undefined;
      try {
        if (command === '' && !listing.complete && requested === undefined) throw new ToolError('SITE_AMBIGUOUS', 'Select a site with --site <site-id>; the home view is bounded.');
        if (command === '' || requested !== undefined || (listing.totalCount === 1 && listing.sites.length === 1)) siteId = selectSite(listing.sites, requested);
      } catch (error) {
        if (!(error instanceof ToolError)) throw error;
        return emit({ ...result, ...listing, error: { code: error.code, message: error.message },
          help: [`unifi-axi site list${context}`, `unifi-axi${context} --site <site-id>`] }, 1);
      }
      const scope = `${context}${siteId ? ` --site ${quote(siteId)}` : ' --site <site-id>'}`;
      return emit({ ...result, ...listing, selectedSite: siteId ?? null,
        help: [`unifi-axi device list${scope}`, `unifi-axi site list${scope}`] });
    } catch (error) {
      const known = error instanceof ToolError;
      const context = `${profileContext}${configContext}`;
      console.log(redactor.text(encode({ ...identity, ...(api ? { api } : {}), error: { code: known ? error.code : 'CONFIG_INVALID',
        message: known ? error.message : 'Unable to read or write protected configuration.' },
        ...(error instanceof UpstreamError ? { upstream: error.upstream } : {}),
        help: error instanceof UpstreamError && ![401, 403].includes(error.upstream.status) ?
          error.upstream.status === 400 ? [
            `Check identifiers and filter syntax with unifi-axi ${command || 'info'} --help.`,
            `Use a site UUID from unifi-axi site list${context}.`,
          ] : error.upstream.status === 404 ? [`unifi-axi ${command.endsWith(' show') ? command.replace(/ show$/, ' list') : 'site list'}${context}${values.site ? ` --site ${quote(values.site)}` : ''}`] :
            ['The API could not complete this read. Retry the read later.'] :
          [`unifi-axi auth status${context}`,
          `unifi-axi profile configure${profileContext || ' --profile <name>'}${configContext} --file <absolute-profile-json>`,
          ...(['', 'site list'].includes(command) ? [`unifi-axi site list${context}${values.site ? ` --site ${quote(values.site)}` : ''}`] : [])] })));
      return 1;
    }
  }
  if (operation || extra) {
    return output({ error: { code: 'NOT_IMPLEMENTED', message: 'This command is not implemented. No network request was sent.' },
      command, status: 'not-implemented', help: [`unifi-axi ${command} --help`] }, 1);
  }
  return output({ command, commands: children.map(({ command, status }) => ({ command, status })),
    help: [`unifi-axi ${command} --help`] });
}
