# Threat model

## Assets

- Sensitive record fields: `diagnosis`, `labResults`, `mrn`.
- User credentials and sessions: password hashes, refresh tokens, access tokens.
- Key material: `MASTER_KEY`, the KMS key pair derived from it, per user DEKs.

## Trust boundaries

1. Browser to API: TLS 1.3 plus an application level hybrid envelope for record fields.
2. API to MongoDB: the database is treated as untrusted storage for record contents.
3. API to Redis: holds session state and job queues, never plaintext tokens or record fields.
4. Deployment secrets: `MASTER_KEY` comes from the environment or a docker secret file.

## Threats and protections

| Threat                                                        | Protection                                                                                                                             |
| ------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| Harvest now, decrypt later on captured traffic                | TLS 1.3 restricted to `X25519MLKEM768:X25519`; record fields additionally sealed in the browser with ML-KEM-768 + X25519               |
| Break of one KEM family (classical or post-quantum)           | Hybrid KEM: the KEK is HKDF over both shared secrets, salted with both ciphertexts, so both must be broken                             |
| Database dump or backup leak                                  | Field level AES-256-GCM; DEKs stored only wrapped by the KMS; MRN stored only as a keyed HMAC blind index                              |
| Ciphertext moved between documents, fields or users           | AAD `collection\|docId\|field\|userId` for fields, `userId\|version` for wrapped DEKs, `pq-vault/records\|userId` for client envelopes |
| Tampered ciphertext, IV, tag or KEM ciphertext                | AES-GCM authentication; KEM ciphertexts bound into the HKDF salt; canonical base64url decoding                                         |
| Key reuse across purposes                                     | Every key comes from HKDF-SHA256 with a distinct `info` label; no string concatenation into keys                                       |
| Nonce reuse                                                   | Random 96 bit IV per value; a fresh DEK per rotation keeps the per key message count low                                               |
| Long lived key compromise                                     | Versioned DEKs, `POST /admin/rotate` re-encrypts every record in idempotent batches                                                    |
| Offline password cracking                                     | Argon2id (m=19456 KiB, t=2, p=1)                                                                                                       |
| User enumeration by login timing                              | Unknown emails are verified against a dummy Argon2id hash; one generic error                                                           |
| Refresh token theft from storage                              | Redis stores `sha256(token)` only; the token lives in an httpOnly, Secure, SameSite=Strict cookie scoped to `/auth`                    |
| Refresh token replay                                          | Rotation on every refresh; reuse of an old token revokes the whole family atomically in Lua                                            |
| Access token forgery, including by a future quantum adversary | Every token carries Ed25519 and ML-DSA-65 signatures; both must verify; 5 minute lifetime                                              |
| Algorithm confusion                                           | Fixed `alg` and `v` in the token header, fixed KEM algorithm id, unknown `kid` rejected                                                |
| Cross user record access                                      | Every query is scoped by `ownerId`; foreign ids return 404                                                                             |
| Malformed input                                               | Zod validation on every body, query and param; strict objects; body size limit                                                         |
| Sensitive responses cached                                    | `Cache-Control: no-store` on record and session responses                                                                              |

## Out of scope

- A compromised client device or browser extension: it sees plaintext before sealing.
- A compromised API host: it holds `MASTER_KEY` and can decrypt everything. A hardware or cloud KMS would narrow this.
- Equality leakage through the blind index: records with the same MRN for the same user are linkable.
- WebPKI authentication: server certificates are still classical (ECDSA or RSA). Only the key exchange is post-quantum.
- Denial of service and rate limiting of login attempts.
- Traffic analysis, such as record sizes and request timing.
