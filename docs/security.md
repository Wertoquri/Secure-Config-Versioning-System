# Security Notes

## Cryptography

- Hash: SHA-256
- Signatures: Ed25519
- Transport: TLS

## Data Handling

- Do not store raw secrets; only metadata and config content.
- Validate config schema before accepting writes.

## Operational Controls

- RBAC (read/write/approve)
- Immutable refs with no force-push
