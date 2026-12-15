import { globSync } from 'node:fs';
import { run } from 'node:test';
import { spec } from 'node:test/reporters';

const files = [
  'test/private-file.mjs',
  'test/paging.mjs',
  'test/transport.mjs',
  ...globSync('test/**/*.test.*').sort(),
];

const tests = run({ files });
tests.on('test:summary', ({ file, success, counts }) => {
  if (file) return;
  if (!success) process.exitCode = 1;
  if (counts.todo || (counts.skipped && process.platform !== 'win32')) {
    console.error('Remove skipped and TODO tests before running validation.');
    process.exitCode = 1;
  }
});
tests.on('test:diagnostic', ({ message }) => {
  if (message.includes('--test-only')) {
    console.error('Remove exclusive tests before running validation.');
    process.exitCode = 1;
  }
});
tests.pipe(spec()).pipe(process.stdout);
