# Secure Config Versioning System (SCVS)

Secure Config Versioning System is a Git-inspired platform for immutable, signed, and auditable configuration versioning (YAML/JSON/TOML). It targets security, auditability, and compliance rather than source-code workflows.

## Highlights

- Signed commits (Ed25519) and content-addressed objects (SHA-256).
- Append-only audit log with CSV export support.
- Policy-as-code and schema validation for configs.
- Multi-tenant mode with API key RBAC.
- Optional MySQL metadata store and a built-in web UI.

## Quick start

### Requirements

- Rust (stable)
- Go (latest stable)
- OpenSSL (for dev TLS cert generation)
- Docker (optional, for MySQL)

### Run the server

```
cargo run --bin scvs-server
```

Open the UI at: `http://127.0.0.1:8080/ui`.

Health endpoint: `GET /health`.

### Run the CLI

```
go run ./cmd/cli --help
```

## Configuration

Core environment variables:

- `SCVS_SCHEMA_PATH`: path to JSON schema for validation.
- `SCVS_POLICY_PATH`: path to JSON policy for rule enforcement.
- `SCVS_API_KEYS`: comma-separated `key:role` pairs.
- `SCVS_REQUIRE_AUTH`: enforce API key usage.
- `SCVS_MULTI_TENANT`: enable multi-tenant mode.
- `SCVS_TENANTS`: allowlist (comma-separated) for tenants.
- `SCVS_REQUIRE_TENANT`: require `X-Tenant` header.

### TLS / HTTPS

```
SCVS_TLS_CERT=path/to/cert.pem
SCVS_TLS_KEY=path/to/key.pem
SCVS_BIND_ADDR=127.0.0.1:8080
```

When both cert and key are provided, the server listens on `https://<bind_addr>`.

### MySQL metadata (optional)

```
SCVS_MYSQL_URL=mysql://scvs:scvs@127.0.0.1:3306/scvs_meta
```

When set, refs/audit/proposals metadata are stored in MySQL. `GET /health` returns `mysql_ok` and can be `degraded` when MySQL is down.

## Examples

### Push a config

```
go run ./cmd/cli push \
	--file configs/sample.yaml \
	--ref dev \
	--key .secrets/scvs.key \
	--api-key token-write
```

### Diff refs

```
go run ./cmd/cli diff --from ref:dev --to ref:staging
```

### Audit export (CSV)

```
go run ./cmd/cli audit --limit 50 --format csv --out audit.csv
```

### Propose + approve

```
go run ./cmd/cli propose --ref prod --file configs/sample.yaml --key .secrets/scvs.key --api-key token-write
go run ./cmd/cli approve --id <proposal_id> --api-key token-approve
```

### Rollback

```
go run ./cmd/cli rollback --ref dev --to commit:<hash> --key .secrets/scvs.key --api-key token-write
```

## Schema validation

```
{
	"required": ["service.name", "limits.max_qps"],
	"properties": {
		"service.name": "string",
		"service.feature_flags.new_checkout": "boolean",
		"limits.max_qps": "integer",
		"limits.timeout_ms": "integer"
	}
}
```

## Policy-as-code

```
{
	"rules": [
		{ "type": "max_number", "path": "limits.max_qps", "max": 2000 },
		{ "type": "deny_value", "path": "service.feature_flags.new_checkout", "value": false }
	]
}
```

## CI policy checks

GitHub Actions validates all config files under `configs/` (YAML/JSON/TOML), excluding `schema.json`, `policy.json`, and `invalid.*`.

Local run (same as CI loop):

```
cargo build --bin scvs-policy-check
for f in $(git ls-files configs | grep -E '\.(ya?ml|json|toml)$' | grep -v '^configs/schema.json$' | grep -v '^configs/policy.json$' | grep -v '^configs/invalid\.'); do
	./target/debug/scvs-policy-check --schema configs/schema.json --policy configs/policy.json --file "$f"
done
```

## Web UI

UI is served at `/ui`. Provide API key and tenant in the header controls.

## Repository layout

- `cmd/server`: Rust API server
- `cmd/cli`: Go CLI
- `internal/*`: domain modules (auth, crypto, storage, refs, audit, policy)
- `api/openapi.yaml`: API contract stub
- `docs/*`: architecture, threat model, security notes

## Notes

- This repository stores only metadata and configuration content, not secrets.
- Replace placeholder values and sample data as the implementation grows.
