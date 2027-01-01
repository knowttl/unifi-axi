import { readFile, writeFile } from 'node:fs/promises';
import { catalogue, description, guidance, examplesFor, versions } from '../dist/catalogue.js';
import { internalCatalogue } from '../dist/internal-catalogue.js';
import { localCommands } from '../dist/cli.js';

const credentialSchema = JSON.parse(await readFile(new URL('../src/axi-credential.schema.json', import.meta.url), 'utf8'));
credentialSchema.properties.apiContract = { enum: versions };
await writeFile(new URL('../dist/axi-credential.schema.json', import.meta.url), `${JSON.stringify(credentialSchema, null, 2)}\n`);

await writeFile(new URL('../dist/capabilities.json', import.meta.url), `${JSON.stringify({
  stage: 'B4.11', operations: catalogue,
  internalOperations: internalCatalogue.map(({ id, command, operationName, method, path, effect, status, versions }) =>
    ({ id, command, operationName, apiSurface: 'internal', unofficial: true, method, path, effect, status, versions })),
  localCommands,
  unsupported: ['UniFi OS backup/restore', 'Administrator creation or invitation', 'WireGuard client peers', 'SSH', 'Undocumented endpoints other than those of the opt-in internal commands'],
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
  'Voucher codes, Wi-Fi passphrases and personal Wi-Fi passwords are hidden by default and appear as [REDACTED], and the output adds secrets.hidden with the setting that shows them. The profile field showSecrets: true (UNIFI_AXI_SHOW_SECRETS=true for an environment profile) shows them and enables --secret-output <absolute-path>. The separate allowSecretExport: true enables only --secret-output and keeps values hidden in ordinary output. Neither is a command line flag. The stored API key, credential-named fields, PEM blocks and JWTs stay hidden even with showSecrets on. Export uses a new file in an existing private directory. See the [README reading notes](../README.md#commands) for ordinary output and list pagination metadata. Hosted exports are denied. Diagnostic error codes remain visible.',
  'Use site list to discover site UUIDs; select one with --site <site-id> when home reports ambiguity.',
  'Unknown application versions require an explicit profile apiContract for visibly unverified read-only investigation and cannot execute writes.',
  'Reads and writes are both allowed without a setting. The controller decides what the API key may do. UNIFI_AXI_READ_ONLY=true refuses every write. A profile can restrict writes with writes.allowWrites: false or a writes.operations list of exact operation and variant grants. A preview always hides secrets in the request and the current state. An executed write result follows showSecrets, and its receipt holds only IDs and digests, so created voucher codes and passphrases reach only a --secret-output file.',
  'Network create, update and delete preview by default. Creation and update support GATEWAY, SWITCH and UNMANAGED, with a protected --body-file. Execution requires --execute, --confirm and a stable --request-id. Update uses PUT replacement semantics. Delete force defaults and overrides are confirmation-bound.',
  'Use write show and write reconcile with --request-id for durable ownership recovery. Both are labelled read because they only read the controller. write reconcile also records what it observed in the local journal. Unknown outcomes never authorize another send. Native Windows writes remain unavailable. Hosted runs refuse setup and local secret export. They also refuse official writes unless the profile sets writes.allowWrites: true, and internal writes unless it sets internalApi.allowWrites: true and an internalApi.operations list.',
  'Wi-Fi broadcast create/update/delete, hotspot voucher create/delete/delete-many and Network 11.1.61 hotspot guest unauthorize/unauthorize-many/password issue/revoke use the same write controls. Voucher and hotspot guest bulk deletion intersect the original predicate with exactly the previewed IDs. Generation retains all batch IDs. Optional --secret-output on generation, personal Wi-Fi password issuance or Wi-Fi writes additionally requires profile showSecrets: true or allowSecretExport: true and reserves a protected destination before mutation. Delivery failure preserves vendor acceptance. Repeat the exact owned request to recover secrets through reads without another generation.',
  'Use auth status, profile list and config path offline. Configure with profile configure --profile <name> --file <absolute-profile-json>.',
  'Secrets must be env/file references, never argv or inline profile values. TLS verification cannot be disabled.',
  'Internal commands (DHCP reservations, client block and reconnect, client alias and note, switch ports and port profiles, static and traffic routes, port forwarding and NAT, access point groups, custom DHCP options, radios and device settings, firmware upgrades, WAN and VPN configuration, RADIUS profiles and users, threat management and country restrictions, backups, admin roles, alerts and syslog) use the unofficial controller API. It is off until the profile sets internalApi.enabled: true, which is a choice of surface rather than a permission limit. Internal writes then follow the same write setting, with optional internalApi.allowWrites and internalApi.operations restrictions.',
  `These changes are hard to undo and run only when internalApi.operations names them: ${internalCatalogue.filter(entry => entry.named).map(entry => entry.operationName).join(', ')}.`,
  ...internalCatalogue.map(entry => `Internal command \`${entry.command}\` (${entry.id}): ${entry.effect}, ${entry.status}.`),
  'No router access or live write is authorized by this catalogue.', '',
  '| Command | Effect | Status |', '|---|---|---|',
  ...catalogue.map(entry => `| ${entry.command} | ${entry.effect} | ${entry.status} |`), '',
].join('\n'));
