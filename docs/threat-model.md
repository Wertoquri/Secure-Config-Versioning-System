# Threat Model

## Assets

- Config contents (YAML/JSON/TOML)
- Signed commits and refs
- Audit log

## Trust Model

- Server is zero-trust toward clients.
- Clients are responsible for signing.

## Threats (MVP)

- Tampering with stored objects
- Replay or deletion of history
- Unauthorized writes

## Mitigations (MVP)

- Content-addressed storage with SHA-256
- Mandatory Ed25519 signatures
- Append-only audit log
