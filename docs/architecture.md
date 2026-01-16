# Architecture

## High-Level Flow

1. CLI generates content-addressed objects and signs commits locally.
2. API server verifies signatures and writes immutable objects.
3. Metadata is stored in a SQL database; blobs are in object storage.
4. Audit log records every write event (append-only).

## Components

- CLI (`confctl`)
- API Server (Rust)
- Metadata DB (SQLite/PostgreSQL)
- Object storage (filesystem/S3)

## Non-Goals (MVP)

- Merge/rebase workflows
- Secret storage (only metadata and config content)
