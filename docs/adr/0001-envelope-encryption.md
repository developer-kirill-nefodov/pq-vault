# ADR 0001: Envelope encryption with per user DEKs

- Status: Accepted
- Date: 2026-12-16

## Context

Records hold medical data that must stay confidential if MongoDB, a backup or a replica leaks. Keys must be rotatable without downtime, and a single master secret is the only thing the deployment can reasonably protect.

## Decision

- Each user gets a random 32 byte DEK per version. Only the wrapped DEK is stored in `keys {userId, version, wrapped, status, createdAt}`.
- The field key is `HKDF-SHA256(DEK, info = "pq-vault/field-key/v1")`.
- Each sensitive field is encrypted separately with AES-256-GCM, a random 12 byte IV and AAD `collection|docId|field|userId`.
- Stored format: `enc:v1:<keyVersion>:A256GCM:<iv>:<ct>:<tag>` in base64url.
- New writes use the highest `active` version. Rotation creates version n+1, marks older ones `retiring` and re-encrypts in a BullMQ job.

## Consequences

- A database leak alone reveals no plaintext.
- The AAD stops ciphertexts from being copied between records, fields or users.
- The self describing format allows mixed versions during rotation.
- Every read unwraps a DEK. This costs about 1.4 ms with the hybrid KEM and can be cached if it becomes hot.
