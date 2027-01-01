# Changelog

## [0.3.1](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.3.0...unifi-axi-v0.3.1) (2027-01-01)


### Features

* manage clients, switch ports, routes and port forwarding over the opt-in internal API ([#93](https://github.com/knowttl/unifi-axi/issues/93)) ([0acf363](https://github.com/knowttl/unifi-axi/commit/0acf363be894f45cab442a2bc7b298e622aafedd))
* manage the remaining UniFi settings over the opt-in internal API ([#96](https://github.com/knowttl/unifi-axi/issues/96)) ([6e34621](https://github.com/knowttl/unifi-axi/commit/6e34621dbf44567609aa4c51edd6f5d2adec25a0))


### Bug Fixes

* apply the shared address and format checks everywhere ([#98](https://github.com/knowttl/unifi-axi/issues/98)) ([402f0ba](https://github.com/knowttl/unifi-axi/commit/402f0ba5b7c6c4f061f94f86e2cd6f81903f2d6c))
* refuse invalid addresses and keep secret handling as documented ([#97](https://github.com/knowttl/unifi-axi/issues/97)) ([8075169](https://github.com/knowttl/unifi-axi/commit/80751690aac230ad2fe35a497bc4d378728e96b0))
* report real route and NAT outcomes and refuse new invalid values ([#95](https://github.com/knowttl/unifi-axi/issues/95)) ([57276ce](https://github.com/knowttl/unifi-axi/commit/57276cebe6f6acb2c2b5ea3bce12a649a19cd5a5))

## [0.3.0](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.2.3...unifi-axi-v0.3.0) (2026-12-25)


### ⚠ BREAKING CHANGES

* client reservation set no longer creates a record for a MAC UniFi has never seen, and no longer accepts name, note or local DNS record fields. client reservation clear now refuses an unknown client instead of reporting no-op.

### Features

* harden internal DHCP fixed IP reservations and record scope decision ([#91](https://github.com/knowttl/unifi-axi/issues/91)) ([574370f](https://github.com/knowttl/unifi-axi/commit/574370f68e72e00853198db78d27585b9964f9b3))

## [0.2.3](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.2.2...unifi-axi-v0.2.3) (2026-12-24)


### Bug Fixes

* hide in hosted runs at least what 0.1 hid ([#89](https://github.com/knowttl/unifi-axi/issues/89)) ([914a24a](https://github.com/knowttl/unifi-axi/commit/914a24a53d3aa5a7eb8af92abeb9a59218505849))

## [0.2.2](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.2.1...unifi-axi-v0.2.2) (2026-12-24)


### Bug Fixes

* hide the API key in any escape case, keep refused write reasons from lists, and raise the notice for every hidden password ([#87](https://github.com/knowttl/unifi-axi/issues/87)) ([fa4d4fb](https://github.com/knowttl/unifi-axi/commit/fa4d4fb828a4cddbadeb27bad2ca7d23e392b526))

## [0.2.1](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.2.0...unifi-axi-v0.2.1) (2026-12-24)


### Bug Fixes

* let the packaged journeys follow the showSecrets switch ([#85](https://github.com/knowttl/unifi-axi/issues/85)) ([5edc6a5](https://github.com/knowttl/unifi-axi/commit/5edc6a5caa11b81cb4488cf9391540113e93ae02))

## [0.2.0](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.1.4...unifi-axi-v0.2.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* A profile without a write setting can now execute writes after the usual preview and confirmation, and the controller's API key permissions decide what succeeds. A profile with internalApi.enabled: true and no write setting can now also change client reservations through the internal API. To keep the former read-only default, set "writes": { "allowWrites": false } in the profile or UNIFI_AXI_READ_ONLY=true, which also refuses internal writes, or set internalApi.allowWrites: false to refuse only those. Vendor secrets stay hidden in ordinary output unless the new showSecrets: true is set, and allowSecretExport: true still permits only --secret-output.

### Features

* add UI coverage ledger and opt-in internal API adapter for DHCP reservations ([#75](https://github.com/knowttl/unifi-axi/issues/75)) ([a8771c4](https://github.com/knowttl/unifi-axi/commit/a8771c47c11762271e4512ef8fc1cd643935324e))
* allow reads and writes by default and add one switch for vendor secrets ([#84](https://github.com/knowttl/unifi-axi/issues/84)) ([e95999f](https://github.com/knowttl/unifi-axi/commit/e95999f10393abd27e9a0b27501836dcca84c6f5))
* per-version catalogue support and Network 11.1.61 Hotspot Guest operations ([#73](https://github.com/knowttl/unifi-axi/issues/73)) ([65e4bb2](https://github.com/knowttl/unifi-axi/commit/65e4bb2245088a89f63f68b8b6e93bcf9d45741d))


### Bug Fixes

* allow hosted internal writes and list internal operations in commands ([#82](https://github.com/knowttl/unifi-axi/issues/82)) ([bdaf7ba](https://github.com/knowttl/unifi-axi/commit/bdaf7bae6d4a9d42c2d810aa3fa27080d2df0f86))
* leave Codex config.toml untouched when installing hooks ([#83](https://github.com/knowttl/unifi-axi/issues/83)) ([4905e06](https://github.com/knowttl/unifi-axi/commit/4905e06f4d611e11198b0153ef7883b58254fdcf))
* prepare offline checks and enforce Node test coverage ([#77](https://github.com/knowttl/unifi-axi/issues/77)) ([ab5d6cb](https://github.com/knowttl/unifi-axi/commit/ab5d6cbcb422a8fe75fcfee467fac7e33b030e19))
* validate offline pnpm metadata before package contract checks ([#76](https://github.com/knowttl/unifi-axi/issues/76)) ([94453cd](https://github.com/knowttl/unifi-axi/commit/94453cd7dc6ed4feeaea0fd32312d818aa64ee7a))

## [0.1.4](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.1.3...unifi-axi-v0.1.4) (2026-12-09)


### Features

* allow writes on UniFi Network 11.1.61 alongside 10.6.109 and 11.0.97 ([#69](https://github.com/knowttl/unifi-axi/issues/69)) ([faabc64](https://github.com/knowttl/unifi-axi/commit/faabc6403eef5c11e09a50f5492ee414fd495f19))


### Performance Improvements

* pool packaged CLI discovery spawns and shard long journey suites ([#64](https://github.com/knowttl/unifi-axi/issues/64)) ([aab4dfc](https://github.com/knowttl/unifi-axi/commit/aab4dfc780cc765e34bd4408d3f7345382db6030))

## [0.1.3](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.1.2...unifi-axi-v0.1.3) (2026-11-03)


### Bug Fixes

* bind integrations to the correct installation ([#54](https://github.com/knowttl/unifi-axi/issues/54)) ([8e7afaf](https://github.com/knowttl/unifi-axi/commit/8e7afaf43607bec816fec8c7476a75434339e181))
* clean up Artium proof state after callback failures ([#55](https://github.com/knowttl/unifi-axi/issues/55)) ([bdcd89e](https://github.com/knowttl/unifi-axi/commit/bdcd89ea15cc2347588244ec93f2e67112abcd33))
* correct network write availability and verification ([#51](https://github.com/knowttl/unifi-axi/issues/51)) ([00b247f](https://github.com/knowttl/unifi-axi/commit/00b247ff95c5a2c6cbf3449e6d150a5fa8804d95))
* reject impossible calendar dates in contract validation ([#53](https://github.com/knowttl/unifi-axi/issues/53)) ([68838e4](https://github.com/knowttl/unifi-axi/commit/68838e49873b3b86a39dd67a44f58a32646048be))

## [0.1.2](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.1.1...unifi-axi-v0.1.2) (2026-11-02)


### Bug Fixes

* license the package under MIT ([#50](https://github.com/knowttl/unifi-axi/issues/50)) ([47ca7f3](https://github.com/knowttl/unifi-axi/commit/47ca7f30731fd97f983099ce35a832895bd8ed83))
* reconcile device MACs and voucher UUIDs case-insensitively ([#48](https://github.com/knowttl/unifi-axi/issues/48)) ([a18c7a0](https://github.com/knowttl/unifi-axi/commit/a18c7a0d5b17a7403aa77bd749af471671cfc9c0))

## [0.1.1](https://github.com/knowttl/unifi-axi/compare/unifi-axi-v0.1.0...unifi-axi-v0.1.1) (2026-11-02)


### Features

* add B4.11 regression and obligation reporting ([#43](https://github.com/knowttl/unifi-axi/issues/43)) ([dff6c50](https://github.com/knowttl/unifi-axi/commit/dff6c501a81d06d71066722d2f9c22153ea88c29))
* add directory-scoped integrations and bounded live context ([#20](https://github.com/knowttl/unifi-axi/issues/20)) ([bc779eb](https://github.com/knowttl/unifi-axi/commit/bc779eb4e3ce8edd4ad55861fd0f6ffa7a7a9907))
* add firewall and ACL writes with verified recovery ([#28](https://github.com/knowttl/unifi-axi/issues/28)) ([86014bd](https://github.com/knowttl/unifi-axi/commit/86014bdf8c985734ae726f073c0bfeff9ca5ddde))
* add guarded network writes and durable request ownership ([#21](https://github.com/knowttl/unifi-axi/issues/21)) ([669fef5](https://github.com/knowttl/unifi-axi/commit/669fef530fe9ee7b8a052c41b2e478e8246ce47c))
* add protected guest access and device actions ([#36](https://github.com/knowttl/unifi-axi/issues/36)) ([3ce379b](https://github.com/knowttl/unifi-axi/commit/3ce379bbd616e4d4c53968ec9a9643cf70626fb1))
* add protected secret exports and full network write variants ([#26](https://github.com/knowttl/unifi-axi/issues/26)) ([04934c3](https://github.com/knowttl/unifi-axi/commit/04934c38bb46916a7a065351c9dcaba6a6da564f))
* add Wi-Fi and voucher writes with protected secret delivery ([#31](https://github.com/knowttl/unifi-axi/issues/31)) ([a808456](https://github.com/knowttl/unifi-axi/commit/a808456640dc93412ae38e1b832844d93fff6c80))
* enable DNS policy and traffic-list writes ([#32](https://github.com/knowttl/unifi-axi/issues/32)) ([02ffbab](https://github.com/knowttl/unifi-axi/commit/02ffbab2f3874489bfdeecd5b7170ac980e3d09f))


### Bug Fixes

* correct pagination, mutation receipts, and CLI guidance ([#47](https://github.com/knowttl/unifi-axi/issues/47)) ([cb46975](https://github.com/knowttl/unifi-axi/commit/cb46975330af8c3975e17595497b0074a5256947))
