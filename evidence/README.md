# Retained B1.1 evidence

These are byte-for-byte copies of the sanitized API evidence pack.
Only the two public contracts and the four application/site fixtures needed by B1.1 are retained.
No private commissioning notes, connection settings, keys or certificates are included.
The SHA-256 values below come from the pack's manifest.json.
Paths are relative to that pack; the repository adds the evidence/ prefix.
Retained observations do not prove packaged product behavior or authorize vendor access.

| Repository file | Pack path | SHA-256 |
|---|---|---|
| sources/network-10.6.109-openapi.json | sources/network-10.6.109-openapi.json | 2356b910f76c175db9a22ce18070c2c40af02d9843ca67628410a5afbfc5086c |
| sources/network-11.0.97-openapi.json | sources/network-11.0.97-openapi.json | 0828aa9f017cce92cd035429c7e19c933d0b3387c561aac17c468b4c2ca8be66 |
| fixtures/OP-001-collected.json | fixtures/OP-001-collected.json | 22b8b0733ea4a1baf2b6f607d30d65278d50ba6d6a05377fa3b99c6faaa0d8d5 |
| fixtures/OP-001-observed.json | fixtures/OP-001-observed.json | 22b8b0733ea4a1baf2b6f607d30d65278d50ba6d6a05377fa3b99c6faaa0d8d5 |
| fixtures/OP-002-collected.json | fixtures/OP-002-collected.json | e451bf6e2d5d43044ff27ffb083cd8bf2331f0b7a5eb9f5f102875af140a4a47 |
| fixtures/OP-002-observed.json | fixtures/OP-002-observed.json | e451bf6e2d5d43044ff27ffb083cd8bf2331f0b7a5eb9f5f102875af140a4a47 |

# Public contracts added after B1.1

Each file is the unmodified public vendor OpenAPI document served at `https://developer.ui.com/network/v<version>/openapi.json`.
The same URL pattern reproduces the retained 10.6.109 and 11.0.97 files byte for byte.
No console was contacted and no capture from a console is used.
`src/contract-versions.json` lists the SHA-256 of every shipped contract and is the single source of shipped versions.

| Repository file | Source URL | SHA-256 |
|---|---|---|
| evidence/sources/network-11.1.61-openapi.json | https://developer.ui.com/network/v11.1.61/openapi.json | 70092bb6fe5f8a3e7c9628ffa31eecf309efdc9a6d5e793142ce3f32a342f587 |
