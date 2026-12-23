import { readFile, writeFile } from 'node:fs/promises';
import { catalogue, description, guidance, examplesFor, versions } from '../dist/catalogue.js';

const credentialSchema = JSON.parse(await readFile(new URL('../src/axi-credential.schema.json', import.meta.url), 'utf8'));
credentialSchema.properties.apiContract = { enum: versions };
await writeFile(new URL('../dist/axi-credential.schema.json', import.meta.url), `${JSON.stringify(credentialSchema, null, 2)}\n`);

await writeFile(new URL('../dist/capabilities.json', import.meta.url), `${JSON.stringify({
  stage: 'B4.11', operations: catalogue,
  unsupported: ['WAN changes', 'VPN changes', 'RADIUS changes', 'UniFi OS backup/restore', 'Firmware upgrades', 'Administrator accounts', 'SSH', 'Undocumented endpoints'],
}, null, 2)}\n`);
await writeFile(new URL('../dist/SKILL.md', import.meta.url), [
  '---', 'name: unifi-axi', 'description: Discover documented UniFi Network Integration API commands and their implementation status.', '---',
  '', '# UniFi AXI', '', description, ...guidance.map(line => line.replaceAll('unifi-axi', 'npx -y @knowttl/unifi-axi')),
  ...catalogue.flatMap(operation => examplesFor(operation).map(example => `\`${example.replace('unifi-axi', 'npx -y @knowttl/unifi-axi')}\``)),
  'Use `unifi-axi commands` for static offline discovery.',
  'Use `unifi-axi <command> --help` for inputs and effects.',
  'Implemented reads include supporting catalogues, WAN/VPN overviews, devices, clients, networks, firewall policies and zones, ACL rules, DNS policies, traffic lists, vouchers, Wi-Fi broadcasts, switching structures and Network 11.1.61 hotspot guests, plus info/site discovery and doctor.',
  'Device reads on Network 11.0.97 and 11.1.61 remain gated by the unresolved CF-007 PoE contract conflict. Network 10.6.109 preserves numeric PoE types.',
  'See the [README commands](../README.md#commands) and [limitations](../README.md#limitations) for supported reads and current contract restrictions.',
  'Voucher codes, Wi-Fi passphrases and personal Wi-Fi passwords are redacted. Standalone voucher, hotspot guest and Wi-Fi exports default off: the selected file profile must set allowSecretExport: true and the caller must supply --secret-output <absolute-path>. Refusal precedes vendor access and file reservation. Export uses a new file in an existing private directory; see the [README reading notes](../README.md#commands) for ordinary output and list pagination metadata. Native read-only semantics remain unchanged. Hosted exports are denied. Diagnostic error codes remain visible.',
  'Use site list to discover site UUIDs; select one with --site <site-id> when home reports ambiguity.',
  'Unknown application versions require an explicit profile apiContract for visibly unverified read-only investigation and cannot execute writes.',
  'Network create, update and delete preview by default. Creation and update support GATEWAY, SWITCH and UNMANAGED, with a protected --body-file. Execution requires writes.allowWrites, exact vendor operation and management variant grants, --execute, --confirm and a stable --request-id. Update uses PUT replacement semantics. Delete force defaults and overrides are confirmation-bound.',
  'Use write show and write reconcile with --request-id for durable ownership recovery. Unknown outcomes never authorize another send. Native Windows writes remain unavailable. Hosted runs refuse only setup and local secret export.',
  'Wi-Fi broadcast create/update/delete, hotspot voucher create/delete/delete-many and Network 11.1.61 hotspot guest unauthorize/unauthorize-many/password issue/revoke use the same write controls. Voucher and hotspot guest bulk deletion intersect the original predicate with exactly the previewed IDs. Generation retains all batch IDs. Optional --secret-output on generation, personal Wi-Fi password issuance or Wi-Fi writes additionally requires profile allowSecretExport: true and reserves a protected destination before mutation. Delivery failure preserves vendor acceptance; repeat the exact owned request to recover secrets through reads without another generation.',
  'Use auth status, profile list and config path offline. Configure with profile configure --profile <name> --file <absolute-profile-json>.',
  'Secrets must be env/file references, never argv or inline profile values. TLS verification cannot be disabled.',
  'No router access or live write is authorized by this catalogue.', '',
  '| Command | Effect | Status |', '|---|---|---|',
  ...catalogue.map(entry => `| ${entry.command} | ${entry.effect} | ${entry.status} |`), '',
].join('\n'));
