import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i;

function markdownUnder(directory: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (relative(root, path) !== join('docs', 'design')) found.push(...markdownUnder(path));
    } else if (entry.name.endsWith('.md') && !/^CHANGELOG/i.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
}

test('repo does not describe a retired gate', () => {
  const files = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']
    .map(name => join(root, name))
    .filter(existsSync);
  const docs = join(root, 'docs');
  if (existsSync(docs)) files.push(...markdownUnder(docs));
  const offenders: string[] = [];
  for (const file of files) {
    readFileSync(file, 'utf8').split('\n').forEach((line, index) => {
      if (gateName.test(line)) offenders.push(`${relative(root, file)}:${index + 1}`);
    });
  }
  if (existsSync(join(root, '.no-mistakes.yaml'))) offenders.push('.no-mistakes.yaml');
  assert.deepEqual(offenders, [], `Retired gate still referenced at: ${offenders.join(', ')}. Describe pnpm check and independent review instead.`);
});
