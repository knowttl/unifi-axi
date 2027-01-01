import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { InternalOperation } from './internal-catalogue.js';
import {
  readBodyFile, validateAgainstSchema,
  type InternalChange, type InternalContext, type InternalSchemaBundle, type ResolvedSite, type SchemaProperty,
} from './internal-context.js';
import settingsFile from './internal-settings-schemas-11.1.61.json' with { type: 'json' };
import systemFile from './internal-system-schemas-11.1.61.json' with { type: 'json' };
import { ToolError } from './security.js';
import { readInternalJson } from './transport.js';
import { digest, type Intent } from './write-journal.js';

const bundle = { ...settingsFile, schemas: { ...settingsFile.schemas, ...systemFile.schemas } } as unknown as InternalSchemaBundle;
const bundles: Record<string, InternalSchemaBundle> = { '11.1.61': bundle };
const fileHash = (name: string) => createHash('sha256').update(readFileSync(new URL(name, import.meta.url))).digest('hex');
// Each file has its own hash in the request bindings, so a new schema never strands a request ID stored by an earlier release.
export const settingsHash = fileHash('./internal-settings-schemas-11.1.61.json');
export const systemHash = fileHash('./internal-system-schemas-11.1.61.json');
export const objectIdPattern = /^[a-fA-F0-9]{24}$/;

export type Row = Record<string, unknown>;
export type Planned = Pick<InternalChange, 'method' | 'surface' | 'subpath' | 'target' | 'body' | 'state' | 'projection' | 'noop' | 'switchPort' | 'upload'>;

export interface SystemHandler {
  read?(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, values: Record<string, string>): Promise<Row>;
  input(operation: InternalOperation, values: Record<string, string>): Promise<Row>;
  plan(ctx: InternalContext, operation: InternalOperation, site: ResolvedSite, input: Row): Promise<Planned>;
  acknowledge(ctx: InternalContext, operation: InternalOperation, response: unknown, record: Intent): string | null;
  verify(ctx: InternalContext, siteReference: string, operation: InternalOperation, record: Intent): Promise<boolean>;
  // Reply fields the caller needs once. They are never journaled.
  result?(operation: InternalOperation, response: unknown): Row;
}

export function settingsSchema(version: string, name: string): SchemaProperty & { createRequired?: string[] } {
  return bundles[version]!.schemas[name]!;
}

export function invalid(message: string): never { throw new ToolError('INVALID_ARGUMENT', message); }
export function mismatch(): never { throw new ToolError('RESPONSE_INVALID', 'Internal mutation acknowledgement does not match the selected record.'); }
export const same = (a: unknown, b: unknown) => digest({ value: a ?? null }) === digest({ value: b ?? null });
export const pick = (row: Row, keys: string[]) => Object.fromEntries(keys.map(key => [key, row[key]]));
export const defined = (row: Row, keys: string[]) => Object.fromEntries(keys.filter(key => row[key] !== undefined).map(key => [key, row[key]]));
export const changesNothing = (changes: Row, current: Row) => Object.entries(changes).every(([key, value]) => same(value, current[key]));
export const matchesRecord = (row: Row, record: Intent) => digest(pick(row, record.bodyKeys)) === record.bodyHash;
export const list = (value: unknown): Row[] => Array.isArray(value) ? value as Row[] : [];

export function validated(ctx: InternalContext, schemaName: string, value: unknown): void {
  const pinned = bundles[ctx.version]!;
  const errors = validateAgainstSchema(pinned, pinned.schemas[schemaName]!, value);
  if (errors.length > 0) throw new ToolError('RESPONSE_INVALID', `Internal API response does not match pinned ${ctx.version} schema: ${errors[0]}`);
}

export async function bodyChanges(operation: InternalOperation, values: Record<string, string>): Promise<Row> {
  const parsed = await readBodyFile(operation.command, values['body-file']);
  const errors = validateAgainstSchema(bundle, bundle.schemas[operation.bodySchema!]!, parsed);
  if (errors.length > 0) invalid(`Request body does not match pinned internal schema: ${errors[0]}`);
  if (Object.keys(parsed as Row).length === 0) invalid('Request body must set at least one field.');
  return parsed as Row;
}

export function recordId(value: string | undefined, flag = 'id'): string {
  if (!value || !objectIdPattern.test(value)) invalid(`Invalid --${flag}: expected a 24-character hexadecimal record ID.`);
  return value.toLowerCase();
}

// The records of a v1 reply, which wraps them in meta and data.
export async function readData(ctx: InternalContext, siteReference: string, subpath: string): Promise<(Row & { _id: string })[]> {
  const payload = await readInternalJson(ctx.selected.profile, ctx.secret, siteReference, subpath, undefined, ctx.peer);
  validated(ctx, 'v1Response', payload);
  return (payload as { data: (Row & { _id: string })[] }).data;
}
