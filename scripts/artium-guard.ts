export function guardModuleSource({ guardSource, ports, deniedLog, processLog, canary }: { guardSource: string; ports: number[]; deniedLog: string; processLog: string; canary: string }): string {
  return `import { guardEgress } from ${JSON.stringify(guardSource)};
import {appendFileSync,readFileSync} from 'node:fs';
guardEgress(${JSON.stringify(ports)},()=>appendFileSync(${JSON.stringify(deniedLog)},'denied\\n'));
if (process.argv[1]?.endsWith('/dist/bin.js') || process.argv[1]?.endsWith('unifi-input-consumer.mjs')) {
  const config=JSON.parse(readFileSync(process.env.XDG_CONFIG_HOME+'/unifi-axi/config.json','utf8'));
  if (config.profiles.artium.apiKey.env !== 'ARTIUM_SECRET_0' || process.env.ARTIUM_SECRET_0 !== ${JSON.stringify(canary)}) throw Error('Wrong SecretRef');
  appendFileSync(${JSON.stringify(processLog)},JSON.stringify({pid:process.pid,ppid:process.ppid,config:process.env.XDG_CONFIG_HOME+'/unifi-axi/config.json',secretRef:config.profiles.artium.apiKey})+'\\n');
}
`;
}
