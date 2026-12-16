# ADR 0002: Hybrid ML-KEM-768 + X25519 key encapsulation

- Status: Accepted
- Date: 2026-12-16

## Context

Wrapped DEKs and client envelopes must stay secret for decades, so they are exposed to harvest now, decrypt later attacks. ML-KEM (FIPS 203) is new. X25519 is well studied but falls to a quantum computer.

## Decision

Combine both:

1. `ss1, ct1 = ML-KEM-768.Encaps(pk_mlkem)`
2. `ss2 = X25519(eph_sk, pk_x25519)`, `ct2 = eph_pk`
3. `kek = HKDF-SHA256(ikm = ss1 || ss2, salt = ct1 || ct2, info)`
4. `AES-256-GCM(kek, payload, aad)`

`info` separates purposes: `pq-vault/dek-wrap/v1` for DEKs (AAD `userId|version`) and `pq-vault/client-envelope/v1` for browser envelopes (AAD `pq-vault/records|userId`). The KMS key pair is derived from `MASTER_KEY` through HKDF, so the deployment holds one secret only.

The implementation uses `@noble/post-quantum` and `@noble/curves`, so the browser and the server share one code path. Tests check noble against the native ML-KEM in Node 26 (OpenSSL 3.5) in both directions.

## Consequences

- An attacker has to break both ML-KEM-768 and X25519.
- Binding the ciphertexts into the salt prevents ciphertext substitution against the combiner.
- Overhead per wrap is 1120 bytes (1088 + 32) and about 2 ms in JS.
- The server could switch to native ML-KEM for speed without changing the format.
