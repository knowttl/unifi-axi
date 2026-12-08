import { spawnSync } from 'node:child_process';

const host = process.env.UNIFI_AXI_ARTIUM_HOST;
if (!host) {
  console.log('SKIP Artium journeys: opt in with UNIFI_AXI_ARTIUM_HOST and UNIFI_AXI_ARTIUM_OUTPUT (frozen fixture required).');
  process.exit(0);
}
const result = spawnSync(
  'pnpm',
  ['verify:artium', '--host', host, '--output', process.env.UNIFI_AXI_ARTIUM_OUTPUT ?? ''],
  { stdio: 'inherit', shell: process.platform === 'win32' },
);
process.exit(result.status ?? 1);
