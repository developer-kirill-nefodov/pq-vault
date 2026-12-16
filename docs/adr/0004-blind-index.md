# ADR 0004: Blind index for MRN lookup

- Status: Accepted
- Date: 2026-12-16

## Context

Clinicians search by MRN, but the MRN is a direct identifier and must not be stored in plaintext. Randomized encryption makes equality search impossible.

## Decision

- Store `mrnIndex = HMAC-SHA256(blindKey, normalize(mrn))` next to the encrypted MRN, with a MongoDB index on `{ownerId, mrnIndex}`.
- `blindKey = HKDF-SHA256(MASTER_KEY, salt = userId, info = "pq-vault/blind-index/v1")`. It is independent of the DEKs, so rotation does not touch the index.
- `normalize` applies NFKC, removes whitespace and uppercases.

## Consequences

- Exact match lookups by MRN work without decrypting anything.
- Equality leaks: two records of one user with the same MRN are linkable. The per user salt prevents linking across users.
- Without the key the index cannot be brute forced offline. With the master key it can, since the MRN space is small.
- Prefix or fuzzy search is not supported.
