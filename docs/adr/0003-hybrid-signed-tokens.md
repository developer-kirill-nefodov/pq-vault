# ADR 0003: Access tokens signed with Ed25519 and ML-DSA-65

- Status: Accepted
- Date: 2026-12-16

## Context

Access tokens authorize every API call. A forged token means full access to a user's records. Ed25519 alone is not quantum safe, and ML-DSA alone is young.

## Decision

- Format: `b64(header).b64(payload).b64(sigEd25519).b64(sigMlDsa65)` with `header = {alg: "Ed25519+ML-DSA-65", kid, v: 1}`.
- Both signatures cover `b64(header).b64(payload)`. ML-DSA uses the context string `pq-vault/access-token/v1`.
- Verification fails unless both signatures are valid, the header matches exactly and `kid` is known.
- Claims: `sub`, `role`, `iat`, `exp`, `jti`, with a 5 minute lifetime. Refresh is handled by rotating opaque tokens (see the sessions section of the README).
- Signing keys are derived from `MASTER_KEY` through HKDF.

## Consequences

- Forging a token requires breaking both schemes.
- Tokens are about 4.7 KB, mostly the 3309 byte ML-DSA signature. That is fine for an Authorization header but too large for cookies.
- This is not JWT. A fixed algorithm and a custom format avoid the `alg` confusion class of bugs.
