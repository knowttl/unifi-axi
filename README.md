# unifi-axi

Agent-facing CLI for the official UniFi Network Integration API.
Reads and writes are both allowed without a setting, the controller decides what the API key may do, and every write previews first and needs a confirmation.

[![npm](https://img.shields.io/npm/v/@knowttl/unifi-axi)](https://www.npmjs.com/package/@knowttl/unifi-axi)
![Node](https://img.shields.io/badge/node-%3E%3D24.11.0-brightgreen)

[Why](#why-this-exists) | [Quickstart](#quickstart) | [Use with your agent](#use-with-your-agent) | [Commands](#commands) | [Safety](#safety) | [Configuration](#configuration) | [Output and exit codes](#output-and-exit-codes) | [Limitations](#limitations) | [Development](#development) | [Security](#security) | [License](#license)

## Why this exists

Agents that manage a UniFi controller need bounded, structured answers and safe write paths, not raw vendor JSON.
`unifi-axi` covers all official vendor operations of the Network Integration API across shipped contracts (73 on 10.6.109 and 11.0.97; 79 on 11.1.61 including Hotspot Guest operations) and returns bounded TOON on stdout with structured error codes and next-step hints.
Credentials are references only, TLS verification cannot be disabled, and every implemented write requires a preview, a confirmation and a stable request ID.

## Quickstart

Requires Node 24.11.0 or newer.

```sh
npm install --global @knowttl/unifi-axi
unifi-axi --version
unifi-axi
```

Without a profile the home view exits 1 with setup guidance:

```text
error:
  code: PROFILE_REQUIRED
  message: Select a profile with --profile or configure a complete environment profile.
help[3]: unifi-axi auth status,unifi-axi profile configure --profile <name> --file <absolute-profile-json>,unifi-axi site list
```

Configure a profile from a protected JSON file of references (see [Configuration](#configuration)), then make the first authenticated reads:

```sh
unifi-axi profile configure --profile lab --file /absolute/path/profile.json
unifi-axi auth status --profile lab
unifi-axi doctor --profile lab
unifi-axi site list --profile lab
unifi-axi --profile lab --site <site-id>
```

`auth status` resolves references offline.
`doctor` resolves credentials, verifies TLS and reads application information only.
The home view returns application and Site Manager versions plus at most 25 sites.

## Use with your agent

Two optional discovery paths ship; either one is sufficient, and normal read commands install nothing.

- Session hook: preview, then install a directory-scoped integration for `claude`, `codex` or `opencode`.

  ```sh
  unifi-axi setup --app claude --directory /absolute/project --profile lab
  unifi-axi setup --app claude --directory /absolute/project --profile lab --execute --confirm <digest>
  ```

  Setup binds the named file-backed profile and configuration path to that directory, preserves unrelated settings, repairs its managed integration and is a no-op when repeated.
  If another installation takes precedence on `PATH` during setup, the integration uses the current installation's absolute path.
  Claude uses `.claude/settings.json`, Codex uses `.codex/hooks.json`, and OpenCode uses `.opencode/plugins/unifi-axi.ts`.
  Setup never creates or edits Codex's `config.toml`.
  Codex 0.124 and later run hooks by default, so set `[features] hooks = true` there yourself only if you turned hooks off.
  On Codex 0.124.0 to 0.128.0 the setting is named `codex_hooks`.
  The hook emits context only when the working directory matches the selected directory.
- Static skill: the generated skill is exported at `@knowttl/unifi-axi/skill` for on-demand discovery without hooks.

## Commands

Run `unifi-axi commands` for the offline catalogue with each operation's id, effect and status.
Each row's `apiSurface` is `official` or `internal`, and the internal operations are listed with their effect even while the internal API is disabled.
Run `unifi-axi <command> --help` for flags, defaults and effects.
Global flags: `--help`, `--config <absolute-path>`, `--profile <name>`, `--site <site-id>`, `--full`.

| Group | Commands |
|---|---|
| Local | `commands`, `doctor`, `auth status`, `profile list`, `profile configure`, `config path`, `setup`, `--version` |
| Application and sites | `info`, `site list` |
| Inventory | `device list/show/pending list/adopt/remove/action`, `device statistics latest`, `device interfaces ports action`, `device-tag list`, `client list/show/action`, `network list/show/references`, `country list`, `dpi application list`, `dpi category list`, `radius profile list`, `vpn server list`, `vpn site-to-site-tunnel list`, `wan list` |
| Policies | `firewall policy list/show/create/update/patch/delete/order show/order set`, `firewall zone list/show/create/update/delete`, `acl-rule list/show/create/update/delete/order show/order set`, `dns policy list/show/create/update/delete`, `traffic-list list/show/create/update/delete` |
| Wi-Fi and guests | `wifi broadcast list/show/create/update/delete`, `hotspot voucher list/show/create/delete/delete-many` |
| Switching | `switching lag`, `switching mc-lag-domain`, `switching switch-stack` (each `list` and `show`) |
| Networks | `network create`, `network update`, `network delete` |
| Write recovery | `write show --request-id <id>`, `write reconcile --request-id <id>` |
| Unofficial, opt-in | `client reservation list/show/set/clear`, `client block/unblock/reconnect`, `client metadata list/show/set`, `switch port list/set/reset`, `switch port-profile list/show/create/update/delete`, `route static list/show/create/update/delete`, `route traffic list/show/create/update/delete`, `port-forward list/show/create/update/delete`, `nat list/show/create/update/delete`, `ap-group list/show/create/update/delete`, `dhcp-option list/show/create/update/delete`, `network dhcp-option list/set/clear`, `device radio list/set`, `device config show/set`, `device firmware list/upgrade`, `wan config list/show/update`, `vpn config list/show/create/update/delete`, `radius config list/show/create/update/delete`, `radius user list/show/create/update/delete`, `threat show/set`, `country-block show/set`, `backup list/create/delete/restore`, `backup schedule show/set`, `admin role list/set/revoke`, `alerts show/set`, `syslog show/set` |

Unimplemented operations exit 1 with `NOT_IMPLEMENTED` before network access.
At the current head every catalogue entry reports `implemented`.

Reading notes:

- Lists use bounded paging and report `count`, `totalCount`, `offset` and `complete`, and accept `--offset`, `--limit` and `--filter` where the operation documents them.
  An explicit `--limit N` caps the returned rows; `complete: false` and `nextOffset` identify where to resume with `--offset`.
  Without `--limit`, enumeration uses pages of 25 (100 for vouchers) until complete within the read budget.
  `--limit 0` reads metadata only.
  Voucher and Wi-Fi lists retain this pagination metadata on stdout when using `--secret-output`, alongside exported IDs and the delivery receipt.
- Enumeration is bounded to 100 pages, 10,000 rows, eight MiB across responses and thirty seconds, then fails with `READ_INCOMPLETE` and guidance.
- Details verify the returned ID against the requested resource and never substitute a similar resource.
- Select a site with `--site <site-id>`, then the profile `siteId`, then the sole discovered site.
  Otherwise the home view reports `SITE_AMBIGUOUS` or `SITE_REQUIRED`.
- Every live command bootstraps from the actual Network `applicationVersion`.
  Versions 10.6.109, 11.0.97 and 11.1.61 select their matching contract.
  An unknown version returns `UNVERIFIED_API_VERSION`.
  A profile `apiContract` of one of those versions permits read-only investigation that stays visibly `unverified`, and never enables writes.
- `api.writesAvailable` reports whether a network write can run on a shipped application version outside Windows.
  It is true without a write setting, except in hosted execution, where it needs `writes.allowWrites: true`.
  It is false under `UNIFI_AXI_READ_ONLY`, `writes.allowWrites: false`, or a `writes.operations` list that holds neither `deleteNetwork` nor a matching create/update operation and management variant (`UNMANAGED`, `SWITCH` or `GATEWAY`).
- Long text is bounded to 1,000 characters plus an ellipsis; `--full` on `info` and `client list` shows more, still redacted.

Write commands follow the same preview, confirm and recover pattern, take `--body-file <path>` where a body is needed, and are described in [Safety](#safety).
Pass `--secret-output <absolute-path>` for protected secret export to `hotspot voucher list`, `show` and `create`, `wifi broadcast list`, `show`, `create` and `update`, `hotspot guest list` and `show`, and `hotspot guest password issue`.

## Safety

- Reads and writes are both allowed without a setting, for file profiles and environment profiles alike.
  The controller decides what the API key may do, so give the key only the permissions you want an agent to have.
- `UNIFI_AXI_READ_ONLY=true` or `1` refuses every write, whatever the profile says.
  It accepts only `1`, `0`, `true` or `false`, case-insensitively.
- A profile can restrict writes further, as a workaround rather than the recommended way to scope access.
  `writes.allowWrites: false` refuses every write.
  A `writes.operations` list allows only the exact grants it names, and an empty list refuses every write.
  With a list, some operations also need a qualified grant, for example `createNetwork:<management>` or `executeConnectedClientAction:<action>`.
  Legacy `OP-049` and `OP-050` entries are readable profile syntax but do not match any write.
  To keep the former read-only default, set `"writes": { "allowWrites": false }` or `UNIFI_AXI_READ_ONLY=true`.
- Hosted execution (`UNIFI_AXI_HOSTED=1`) keeps the former default until the host passes a setting.
  There a write needs `writes.allowWrites: true`, and an internal write needs `internalApi.allowWrites: true` with an `internalApi.operations` list.
- Each write is previewed first.
  Repeat the command with `--execute --confirm <confirmation> --request-id <stable-id>`.
  The confirmation binds the normalized request, resolved path, body, target set, selected resource state, origin, profile, credential reference, application version, contract hash, TLS leaf and connection route.
  Changed bindings fail closed, and `update` commands replace the resource rather than merge.
- Grant names for a `writes.operations` list, by family:

  | Family | Grants |
  |---|---|
  | Network | `createNetwork`, `updateNetwork`, `deleteNetwork` |
  | Firewall policy | `createFirewallPolicy`, `updateFirewallPolicy`, `patchFirewallPolicy`, `deleteFirewallPolicy`, `updateFirewallPolicyOrdering` |
  | Firewall zone | `createFirewallZone`, `updateFirewallZone`, `deleteFirewallZone` |
  | ACL rule | `createAclRule`, `updateAclRule`, `deleteAclRule`, `updateAclRuleOrdering` |
  | DNS policy | `createDnsPolicy`, `updateDnsPolicy`, `deleteDnsPolicy` |
  | Traffic list | `createTrafficMatchingList`, `updateTrafficMatchingList`, `deleteTrafficMatchingList` |
  | Wi-Fi broadcast | `createWifiBroadcast`, `updateWifiBroadcast`, `deleteWifiBroadcast` |
  | Hotspot voucher | `createVouchers`, `deleteVoucher`, `deleteVouchers` |
  | Clients and devices | `executeConnectedClientAction`, `adoptDevice`, `removeDevice`, `executeAdoptedDeviceAction`, `executePortAction` |

- Unknown outcomes are never retried.
  An exclusive claim and a synced intent precede dispatch, and a synced `unknown` record precedes any possible send.
  Reusing an owned request ID runs read-only reconciliation instead of resending.
  `write show` and `write reconcile` carry the `read` effect label, because labels describe the effect on the controller and they only read it.
  `write reconcile` records a separate observation in the local journal.
  Receipts distinguish `not-sent`, `unknown`, `rejected`, `accepted`, `verified` and `no-op`, with an audit ID.
  A lost acknowledgement stays `unknown`, and a similar resource never proves creation.
  Network update verification checks replacement expectations, including omitted settings, rather than only submitted fields.
  Network create/update verification treats omitted and null `dhcpGuarding` as disabled; retained enabled guarding keeps the receipt `accepted`.
  Omitted gateway `mdnsForwardingEnabled` delegates to the site default, so either read-back boolean can verify; an explicitly supplied boolean must match.
  Device adoption matches pending/adopted devices and acknowledgement MAC addresses case-insensitively, while confirmation and request-ID binding retain the submitted body's casing.
  Voucher creation and bulk-deletion reconciliation compare UUIDs case-insensitively.
- HTTP 4xx mutation responses, including 401 and 403, produce terminal `rejected` receipts with sanitized vendor diagnostics.
  A rejected write changed nothing, and the receipt passes on the vendor's reason, also when a 401 or 403 answer is plain text.
  For a 401 or 403 the error message says that nothing was changed.
  A hosted run without a `showSecrets` setting leaves plain text and lists from a 401 or 403 answer out.
  Their request IDs remain final; preview a corrected request and use a new request ID.
  Transport loss, timeouts, and server failures after possible dispatch remain `unknown` and must not be resent.
- The write journal lives under `$XDG_STATE_HOME/unifi-axi/writes.log/` (or `.local/state/unifi-axi/writes.log/` under the home directory) with owner-only access, or under the absolute directory in `UNIFI_AXI_WRITE_LOG`.
  It stores hashes, audit IDs, resource IDs, outcomes and sanitized refusal diagnostics; request bodies and credentials are not stored as journal fields.
  Keep the same profile, configuration and journal location across invocations.
- Vendor secrets are hidden by default.
  Voucher `code`, Wi-Fi `passphrase` and personal Wi-Fi `password` values appear as `[REDACTED]`, and the output adds `secrets.hidden` with the setting that shows them.
- `"showSecrets": true` in the profile, or `UNIFI_AXI_SHOW_SECRETS=true` for an environment profile, shows those values and enables `--secret-output`.
  The switch is never a command line flag, so an agent cannot turn it on in a call.
- A write preview always hides secrets, with the switch on too, because it holds your own request and the current state.
  An executed write result follows the switch, but its receipt holds only IDs, digests and outcomes, so new voucher codes and passphrases reach only a `--secret-output` file.
- `"allowSecretExport": true` keeps its former meaning: it enables `--secret-output` only, and values stay hidden in ordinary output.
  It is a separate setting, so `showSecrets: false` with `allowSecretExport: true` hides values in output and allows export to a private file.
- The stored API key is never shown, whatever the switch says.
  It is redacted in raw, JSON-escaped, URL-encoded, double URL-encoded, form-encoded, base64 and base64url forms, in output, refusal reasons and the journal.
  Credential-named fields such as `apiKey`, `token` and `authorization`, private key blocks and JWTs stay redacted even with `showSecrets` on.
- `--secret-output <absolute-path>` writes voucher codes, Wi-Fi passphrases and personal Wi-Fi passwords to a private file.
  It works on `hotspot voucher list`, `show` and `create`, `wifi broadcast list`, `show`, `create` and `update`, `hotspot guest list` and `show`, and `hotspot guest password issue`.
  The destination must be a new file in an existing private directory, and exported files use mode 0600.
  Without `showSecrets` or `allowSecretExport`, `SECRET_EXPORT_DENIED` refuses before any credential or vendor access.
  Hosted execution refuses `--secret-output`.
  Never issue a new generation request to recover an existing code; use `write reconcile` and re-export with `show --secret-output`.
- `hotspot voucher delete-many` requires `--filter`, previews the matching IDs and restricts deletion to those IDs together with the original filter.
  An approved voucher that stops matching the filter can survive; the receipt remains `accepted` while any approved ID is still present.
- Request bodies are validated against the selected contract and reject undeclared fields before any mutation.
  Contract `date` and `date-time` fields in requests and responses must contain real calendar dates, including leap-year rules; impossible dates such as `2026-02-30` are rejected.
  For STANDARD WPA2_PERSONAL broadcasts, explicitly set `securityConfiguration.fastRoamingEnabled`; preview warns when it is missing.
- Disruptive actions (restart, PoE power cycle, guest authorization) are accepted, not proven complete: receipts stay `accepted`.

## Configuration

Configuration file: `--config`, then `UNIFI_AXI_CONFIG`, then `$XDG_CONFIG_HOME/unifi-axi/config.json` (or `.config/unifi-axi/config.json` under the home directory).
Use `unifi-axi config path` to find it and `unifi-axi profile list` to list profiles.
Profile selection: `--profile`, `UNIFI_AXI_PROFILE`, a complete environment profile, the default profile, then the sole profile.

```json
{
  "version": 1,
  "defaultProfile": "lab",
  "profiles": {
    "lab": {
      "origin": "https://controller.example",
      "apiKey": { "env": "UNIFI_AXI_API_KEY" }
    }
  }
}
```

- `apiKey` takes exactly one environment or absolute local file reference, and defaults to `UNIFI_AXI_API_KEY`.
- Optional profile fields: `siteId`, `apiContract`, `showSecrets`, `allowSecretExport`, `tls`, `writes` and `internalApi`.
  `profile configure` stores the file as given and adds no write setting.
  Inline secrets and secret flags are refused.
- An environment profile needs `UNIFI_AXI_ORIGIN` and `UNIFI_AXI_API_KEY`.
  Optional: `UNIFI_AXI_SITE_ID`, `UNIFI_AXI_API_CONTRACT`, `UNIFI_AXI_SHOW_SECRETS`, `UNIFI_AXI_TLS`, `UNIFI_AXI_WRITES` and `UNIFI_AXI_INTERNAL_API` (the last three are strict JSON objects).
  `UNIFI_AXI_SHOW_SECRETS` applies only to environment profiles and accepts `1`, `0`, `true` or `false`.
  A partial environment profile fails with `CONFIG_INVALID`.
- Other variables: `UNIFI_AXI_CONFIG`, `UNIFI_AXI_PROFILE`, `UNIFI_AXI_READ_ONLY`, `UNIFI_AXI_WRITE_LOG`.
- Secret and config files must be owner-only and configs cannot be group- or world-writable; unsafe files fail with `CONFIG_INSECURE` before any authenticated request.
  No credential store or token cache is created.
- TLS uses system trust and hostname verification.
  An appliance profile may set `tls.trustedCertificatePem` and `tls.peerFingerprintSha256` together, plus an optional IP `tls.connectAddress` that changes only the TCP destination.
  Certificate failures return `TLS_REJECTED` without retrying or sending credentials.
- Request body files must be owner-only: use `chmod 600 '<body-file>'` on POSIX or a protected owner ACL on Windows.
  Write command help includes the body fields, subtype requirements, and the packaged contract location for nested schemas.
- The credential schema ships as `dist/axi-credential.schema.json` with `apiKey` marked `x-secret`.
- Metadata exports: `./catalogue`, `./capabilities`, `./skill` and `./credential-schema`.

### Self-signed controllers reached by IP

When the certificate contains a DNS subject alternative name but no matching IP subject alternative name, a pinned IP origin still fails hostname verification.
Set `origin` to `https://<certificate-dns-name>` (including the controller port when needed), and set `tls.connectAddress` to the controller IP.
The TCP connection uses that IP while TLS SNI, certificate hostname verification, and the HTTP Host header use the origin DNS name.
DNS resolution of that name is not needed with `connectAddress`.

Obtain the certificate from the controller administrator through a trusted channel, or inspect the certificate presented on its TLS port:

```sh
openssl s_client -connect '<controller-ip>:<port>' -servername '<certificate-dns-name>' -showcerts </dev/null
openssl x509 -in '<certificate.pem>' -noout -ext subjectAltName -fingerprint -sha256
```

Save the leaf certificate PEM block as `<certificate.pem>` and independently confirm its SHA-256 fingerprint with the administrator before trusting it.
Set `tls.trustedCertificatePem` to the PEM text and `tls.peerFingerprintSha256` to the fingerprint's 64 hexadecimal digits with colons removed.
Keep all certificate verification enabled, then check the profile with `unifi-axi doctor --profile <name>`.

## Output and exit codes

- Output is TOON on stdout, except `-v`, `-V` and `--version`, which print the bare package version.
- Errors use structured codes, for example `PROFILE_REQUIRED`, `PROFILE_NOT_FOUND`, `PROFILE_AMBIGUOUS`, `AUTH_REQUIRED`, `RESPONSE_INVALID`, `READ_INCOMPLETE`, `TIMEOUT`, `UPSTREAM_ERROR`, `CONTRACT_CONFLICT`, `INVALID_ARGUMENT` and `NOT_IMPLEMENTED`.
- API failures include `upstream.status` and, when available, sanitized vendor `code`, `message` and `requestId` fields.
  HTTP 404 reads return `NOT_FOUND`; other HTTP read failures return `UPSTREAM_ERROR`, with guidance for the failure.
  Mutation refusals follow the receipt rules in [Safety](#safety).
- Exit code 0 is success, 1 is a command error, and 2 is a usage error such as an unknown command, unknown flag, duplicate flag or invalid scalar value.
- Each API request has a ten-second deadline, at most two reads run concurrently, and each response is bounded to one MiB.
- Reads retry transport failures and HTTP 502, 503 and 504 at most twice within the deadline.
  HTTP 401 is never retried, 429 retries only with an exact `Retry-After` of 0, 1 or 2 seconds, and redirects are refused.
  Mutations are never retried by transport.

## UI Coverage Ledger and Opt-In Internal API Adapter

`docs/ui-coverage-ledger.json` tracks UniFi Network 11.1 UI setting areas (`clients-dhcp`, `networks`, `wifi`, `firewall`, `acl`, `dns`, `traffic-lists`, `vouchers`, `hotspot-guests`, `switch-ports-profiles`, `routing-port-forwards`, `device-radio`, `wan-vpn-radius`, and `site-security-system`) mapped to `official`, `internal`, or `gap` surfaces. `pnpm test` and `pnpm check` (through `test/ui-coverage-ledger.test.ts`) fail on undocumented drift between the ledger, `src/commands.json`, and the internal command registry.

**Scope decision (2026-12-31):** On 2026-12-25 the owner permitted UniFi's unofficial internal controller API for DHCP fixed IP reservations only.
The owner then answered question `ec6c0feb-99a0-4744-bfe6-7dab88ba7587` with "Add all fifteen", which widens that decision to the fifteen settings the ledger marked as planned.
All fifteen are built.
The parts of them that are not covered are listed in the ledger as `unmapped`: WireGuard client peers, upgrade-all, custom firmware URLs and automatic upgrades, admin invitation, and the alert email server.

Official-only mode is the default.
Settings absent from Ubiquiti's official Integration API are isolated behind an opt-in, unofficial internal API adapter:

- Disabled by default (`INTERNAL_API_DISABLED` before any network call), because it is an unofficial controller surface.
  This opt-in chooses the surface and is not a permission limit.
  Enable it per profile with `"internalApi": { "enabled": true }` (or `UNIFI_AXI_INTERNAL_API='{"enabled":true}'` for an environment profile).
  A profile that already enabled it for reservations can run the newer change commands too, unless it lists `internalApi.operations` or the change is one of the guarded ones below.
- Changes that are hard to undo run only when `internalApi.operations` names them:
  `upgradeDeviceFirmware`, `createVpnConfig`, `updateVpnConfig`, `deleteVpnConfig`, `createRadiusConfig`, `updateRadiusConfig`, `deleteRadiusConfig`, `createRadiusUser`, `updateRadiusUser`, `deleteRadiusUser`, `restoreBackup`, `setAdminRole` and `revokeAdmin`.
  The list allows only what it names, so it must also name every other internal change the profile should keep.
- Internal writes then follow the same write setting as official writes.
  `internalApi.allowWrites` and `internalApi.operations` are optional restrictions.
  `internalApi.operations` takes operation names such as `setClientReservation`, `blockClient`, `setSwitchPort` or `createPortForward`.
  `unifi-axi <command>` with `--execute` names the grant it needs when it is refused.
  When `internalApi.allowWrites` is absent, `writes.allowWrites` applies.
  `writes.operations` applies to internal writes only when both `internalApi.allowWrites` and `internalApi.operations` are absent.
  `UNIFI_AXI_READ_ONLY=1` refuses all writes.
- Every internal help, read, write preview, receipt, and error response includes explicit `apiSurface: internal` and `unofficial: true` metadata and never mixes with `/proxy/network/integration` calls.
- Schemas are version-pinned (`src/internal-schemas-11.1.61.json`, `src/internal-settings-schemas-11.1.61.json` and `src/internal-system-schemas-11.1.61.json`, supporting Network `11.1.61`).
  Unpinned controller versions fail closed with `UNVERIFIED_API_VERSION`.
- Internal writes enforce the same safety invariants as official writes: preview-first, exact confirmation binding, pre-send drift check, durable `WriteJournal` ownership (`write show` / `write reconcile`), no mutation retries, secret redaction (following `showSecrets`), and read-back verification.
  A change made by someone else after the preview refuses the write.
  An interrupted write reports `OUTCOME_UNKNOWN` and is never sent again.
- Hosted execution runs internal reads, and runs internal writes when the profile sets `internalApi.allowWrites: true` and an `internalApi.operations` list.
  A controller refusal returns `WRITE_REJECTED` with the controller's HTTP status.
- Authentication uses only the existing `X-API-KEY` API key (no username/password, cookie, or session login).
  Payload shapes are hand-made from public client libraries and community notes, not captured from a controller.
  Live controller behavior of the internal API with `X-API-KEY` remains unverified without a real controller.
- Secrets that the controller returns in ordinary records, such as VPN keys, RADIUS secrets and passwords, appear as `[REDACTED]`.
  Previews always hide them, and reads show them only with `showSecrets`.

What each group changes:

- DHCP reservations touch only the reservation fields on an existing client (`_id`, `use_fixedip`, `fixed_ip`, `network_id` on set and change, `_id` and `use_fixedip: false` on clear).
  Unknown clients, invalid IPs, gateway addresses, non-DHCP networks, addresses outside the target subnet and addresses reserved for another client are refused before writing.
- `client block`, `unblock` and `reconnect` take `--mac` of a known client.
  A reconnect leaves nothing to read back, so its outcome stays `accepted`.
- `client metadata set` changes only the alias (`name`) and `note`.
- `switch port set` and `reset` take `--device-mac` and `--port`.
  The controller replaces a device's whole override list, so the other ports are sent back exactly as read.
- `update` on port profiles, routes, port forwarding and NAT changes only the fields in the body file and keeps the rest, unlike an official `update`.
  A `create` that matches an existing record sends nothing, and a `create` reusing another record's name is refused with `NAME_CONFLICT`.
  Controller-managed records are refused with `PROTECTED_RECORD`.
- `ap-group` and `dhcp-option` manage access point groups and custom DHCP option definitions.
  `network dhcp-option set` and `clear` take `--network-id` and `--option-id` and change only that option's value on a corporate or guest network.
- `device radio set` takes `--device-mac` and `--radio ng|na|6e` and sends every other radio back as read.
  `device config set` changes the alias, LED and band steering.
- `device firmware upgrade` upgrades one device to the version the controller offers, and stays `accepted` until `write reconcile` sees that version.
- `wan config update` changes an existing WAN connection, including failover and load balancing.
  It never creates or deletes one, and it can cut the connection you reach the controller over.
- `vpn config` manages VPN servers, clients and site-to-site tunnels. `radius config` and `radius user` manage login servers and their accounts.
- `threat set` changes intrusion prevention and ad blocking, and `country-block set` changes country restrictions.
- `backup create` returns a `downloadPath` once and `backup delete` takes the `--filename` that `backup list` reports.
  `backup restore --file` replaces the whole configuration, including changes made since the backup, and stays `accepted`.
  Restore rests on the weakest source of all: no public client has been seen to call the upload.
- `admin role set` and `revoke` change an existing admin of the site, never a super admin.
- `alerts set` turns alert email on or off, and `syslog set` changes remote logging.
- `unifi-axi <command> --help` lists the accepted body fields.

## Limitations

- The catalogue covers the shipped 10.6.109, 11.0.97 and 11.1.61 contracts, listed in `src/contract-versions.json`.
  Other versions are read-only and unverified.
- Known vendor contract conflicts are blocked rather than normalized, for example all 11.0.97 and 11.1.61 device reads fail with `CONTRACT_CONFLICT` (CF-007), and unknown named firewall protocols are refused.
  The conflict registry is `src/contract-conflicts.json` and the reviewed resolutions are in `src/normalization-ledger.json`.
- WAN, VPN and RADIUS changes, backup and restore, firmware upgrades and administrator roles are absent from the vendor contracts and exist only as the opt-in internal commands.
  UniFi OS console backup and administrator creation are not covered.
- SSH is excluded.
  The unofficial internal controller API covers only the commands listed under [UI Coverage Ledger and Opt-In Internal API Adapter](#ui-coverage-ledger-and-opt-in-internal-api-adapter), is opt-in per profile with `internalApi.enabled: true` and uses only the existing API key.
- The vendor offers no atomic conditional write, so concurrent changes can still occur after the final pre-dispatch read.
- All 32 live mutation probes remain unrun.
  Verification uses local synthetic controllers only and performs no router reads or writes.
- Native Windows ACL, install and write behavior is pending, and native Windows writes remain gated until directory durability is proven.
  Linux results cannot establish Windows behavior.
- Hosted execution denies setup and local secret export.
  Hosted writes stay refused without an explicit profile write setting.
- Stock Artium remains unsupported; the opt-in first-read proof uses a reviewed, temporary local fixture.

## Development

Use Node 24.14.0 and pnpm 10.34.6, as pinned in this checkout.
There are no install hooks or telemetry.

```sh
pnpm check:prepare
pnpm check
```

Run `pnpm check:prepare` with registry access on a new host or after dependency changes.
It installs from the frozen lockfile and resolves runtime dependencies in a temporary directory to cache metadata for the offline package install.
`pnpm check` installs offline from the frozen lockfile, builds before type checking, then runs lint, package and contract checks, and Node tests.
`pnpm test:node` runs every file under `test/` except the support files listed in `scripts/test-node.mjs` and rejects skipped tests on every platform.
`pnpm verify:package-contract` packs and installs offline, checks the published file list, rejects private keys and local build paths, and smoke-tests the installed launcher and exports without an external fixture.
Both `pnpm test` and `pnpm check` enforce that package contract with outbound network denied.
`pnpm verify:packaged -- --task <id>` runs the selected checks against the built, packed and installed executable.
See the [B4.11 regression gate](evidence/B4.11.md) for fixture isolation, combined coverage, acceptance-report semantics and deferred obligations.
The merge gate runs `pnpm check` and an independent review before merge.
`pnpm check` also skips or runs the opt-in proof depending on `UNIFI_AXI_ARTIUM_HOST` and `UNIFI_AXI_ARTIUM_OUTPUT`.
`pnpm verify:artium --host <absolute-reviewed-fixture-path> --output <absolute-external-evidence-directory>` runs the opt-in proof against an external fixture.
Tests never connect to a real controller or use a real API key.
`src/commands.json` owns command names and operation IDs, and the build derives the catalogue, capability metadata and skill from the [retained OpenAPI sources](evidence/README.md).
Releases are published by release-please through npm trusted publishing, only after the merge gate check passes on the exact commit being released.
Merging the release-please pull request tags the release, then the release workflow's `verify` job runs `pnpm check:prepare` and `pnpm check` with no publishing identity, and its `publish` job runs only if `verify` succeeds.
If `verify` fails, nothing is published, although the tag and GitHub release already exist.
Fix the cause on `main` in a commit that release-please releases, such as `fix:`, then merge the next release-please pull request to release again.
Use "Re-run failed jobs" on the release run only for a failure that did not come from the tagged code, because a re-run checks out the same commit.
See [CONTRIBUTING.md](CONTRIBUTING.md) for test-quality rules.

## Security

No `SECURITY.md` ships yet; the security policy is pending.

## License

MIT. See [LICENSE](LICENSE).
