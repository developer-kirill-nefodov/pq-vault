# PQ Vault: task spec

A small service that stores medical records with field-level encryption, secure sessions, and hybrid post-quantum protection.

## Stack

- **Backend:** Node.js 24 (OpenSSL 3.5+), TypeScript `strict`, npm workspaces, Fastify 5, Zod, MongoDB 8 (official driver), Redis 7 (ioredis), BullMQ 5, argon2.
- **Frontend:** React 19 + Vite, TanStack Query, `@noble/post-quantum` and `@noble/curves` in the browser, WebCrypto for AES-GCM and HKDF.
- **Tests and infra:** Vitest, `fastify.inject`, integration tests against the Mongo and Redis from docker compose, GitHub Actions (lint, typecheck, test).

## Machine rules (laptop has crashed from out-of-memory before)

- Run one heavy job at a time: installs, builds and test runs.
- Stop docker containers and dev servers when done.
- Close the browser after each check.

## Structure

```
packages/crypto   pure functions, no I/O
packages/api      Fastify: routes, services, repos, jobs, tls
packages/web      React client
docs/threat-model.md, docs/adr/*.md
docker-compose.yml, .github/workflows/ci.yml, README.md
```

## Requirements

### 1. Field encryption (packages/crypto)

- AES-256-GCM, with a random 12-byte IV per value.
- AAD = `collection|docId|field|userId`.
- Value format: `enc:v1:<keyVersion>:A256GCM:<iv>:<ct>:<tag>` (base64url).
- Keys are derived only with HKDF-SHA256. Never concatenate strings into a key.
- Blind index: `HMAC-SHA256(blindKey, normalize(value))`. blindKey is a separate HKDF key (`info = "pq-vault/blind-index/v1"`).

### 2. Envelope keys + KMS module

- DEK: 32 random bytes per user per version. Only the wrapped DEK is stored: `keys {userId, version, wrapped, status: active|retiring, createdAt}`.
- DEK wrapping uses a hybrid KEM against the KMS public key:
  1. `ss1, ct1 = ML-KEM-768.encapsulate(pkMlkem)`
  2. `ss2 = X25519(ephSk, pkX25519)`, `ct2 = ephPk`
  3. `kek = HKDF-SHA256(ikm = ss1||ss2, salt = ct1||ct2, info = "pq-vault/dek-wrap/v1")`
  4. `wrapped = AES-256-GCM(kek, DEK, aad = userId|version)` together with ct1 and ct2
- Master key: from env or a docker secret. Never in the repo.

### 3. Records API

- `POST /records`: the client sends sensitive fields (`diagnosis`, `labResults`, `mrn`) inside a client envelope (hybrid KEM to `GET /kms/public-key`). The server opens the envelope and encrypts the fields at rest with the user's DEK.
- `GET /records/:id`: the owner only; decrypted.
- `GET /records?mrn=`: lookup by the blind index (a MongoDB index on it).
- Validate every body with Zod.

### 4. Sessions

- **Passwords:** Argon2id (m=19456 KiB, t=2, p=1). For an unknown email, verify against a dummy hash anyway.
- **Refresh token:**
  - 32 random bytes in an httpOnly, Secure, SameSite=Strict cookie.
  - Redis stores `sha256(token) → {userId, familyId, exp}`.
  - Rotate the token on every refresh. Reusing an old token revokes the whole family, atomically (Lua).
- **Access token:** lives 5 minutes. Format: `b64(header).b64(payload).b64(sigEd25519).b64(sigMlDsa65)`, where `header = {alg:"Ed25519+ML-DSA-65", kid, v:1}`. Both signatures must verify.
- **Endpoints:** `/auth/register | login | refresh | logout`.

### 5. TLS

- HTTPS server: TLS 1.3 only, groups `X25519MLKEM768:X25519`.
- A script or test proves the negotiated group is X25519MLKEM768, e.g. with `openssl s_client -groups X25519MLKEM768`.

### 6. Key rotation

- `POST /admin/rotate` creates a new DEK version and enqueues a BullMQ job.
- The job re-encrypts in batches of 500. It is idempotent and reports progress.
- During rotation, old values stay readable and new writes use the new version.

### 7. Client (packages/web)

Screens: login, a record form (with in-browser encryption of the sensitive fields), record view, search by MRN.

## Acceptance tests (must be in CI)

- Encrypt then decrypt returns the original value. A changed byte, tag or AAD makes decryption fail. IVs are unique across 10k encryptions.
- Hybrid KEM: wrap and unwrap work; a tampered ct1 or ct2 fails. Use ML-KEM known-answer vectors if Node or noble expose them.
- Search by MRN finds the record; the plaintext MRN is never stored.
- Of 3 parallel refreshes with the same token, exactly 1 succeeds. Reusing an old token revokes the family.
- An access token with either signature broken returns 401.
- After rotation, every record reads correctly and carries the new keyVersion.
- The TLS check shows X25519MLKEM768.

## Docs (last step)

- `docs/threat-model.md`: a table of threat → protection, plus what is out of scope.
- Four ADRs: envelope encryption, hybrid KEM, hybrid-signed tokens, blind index.
- README:
  - a diagram;
  - `docker compose up`;
  - a benchmark of key and ciphertext sizes and speed (ML-KEM/ML-DSA vs X25519/Ed25519);
  - limitations: equality leaks through the blind index; WebPKI certificates are still classical; a compromised client is out of scope.

## Order of work

1. **M0:** Set up Node 24 and check OpenSSL 3.5 and `crypto.encapsulate`. Verify the exact ML-KEM and ML-DSA API names in the installed Node's docs. Then the monorepo, compose and CI.
2. **M1:** crypto core.
3. **M2:** hybrid KEM and KMS.
4. **M3:** records.
5. **M4:** sessions.
6. **M5:** hybrid-signed tokens.
7. **M6:** TLS.
8. **M7:** client.
9. **M8:** rotation.
10. **M9:** docs.

Commit after each step with CI green.
