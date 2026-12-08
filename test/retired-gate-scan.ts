import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

const gateName = /(?<![.\w/-])no-mistakes(?![\w-])/i;

function markdownUnder(root: string, directory: string): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      if (relative(root, path) !== join('docs', 'design')) found.push(...markdownUnder(root, path));
    } else if (/\.(md|markdown)$/i.test(entry.name) && !/^CHANGELOG(\.(md|markdown))?$/i.test(entry.name)) {
      found.push(path);
    }
  }
  return found;
}

export function scanRetiredGate(root: string): string[] {
  const files = ['AGENTS.md', 'CLAUDE.md', 'CONTRIBUTING.md', 'README.md']
    .map(name => join(root, name))
    .filter(existsSync);
  const docs = join(root, 'docs');
  if (existsSync(docs)) files.push(...markdownUnder(root, docs));
  const offenders: string[] = [];
  for (const file of files) {
    readFileSync(file, 'utf8').split('\n').forEach((line, index) => {
      if (gateName.test(line)) offenders.push(`${relative(root, file)}:${index + 1}`);
    });
  }
  if (existsSync(join(root, '.no-mistakes.yaml'))) offenders.push('.no-mistakes.yaml');
  return offenders;
}
