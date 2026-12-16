# PQ Vault

A small service that stores medical records with field level encryption, secure sessions and hybrid post-quantum protection:

- Record fields are sealed in the browser with **ML-KEM-768 + X25519**. At rest they are encrypted with per user DEKs (AES-256-GCM).
- DEKs are wrapped with the same hybrid KEM. Key rotation runs as a background job.
- Access tokens carry two signatures, **Ed25519 and ML-DSA-65**. Refresh tokens rotate, and reuse is detected.
- HTTPS runs on TLS 1.3 only, with the **X25519MLKEM768** key exchange.

The full specification is in [docs/PROJECT.md](docs/PROJECT.md). Design decisions are in [docs/adr](docs/adr) and threats are in [docs/threat-model.md](docs/threat-model.md).

## Architecture

```mermaid
flowchart LR
  subgraph Browser["Browser (packages/web)"]
    UI[React UI] --> Seal["sealBox: ML-KEM-768 + X25519<br/>HKDF, AES-256-GCM"]
  end

  subgraph API["API (packages/api, Fastify)"]
    Auth["/auth: Argon2id,<br/>rotating refresh cookie"]
    Records["/records"]
    KMS["KMS: hybrid key pair<br/>derived from MASTER_KEY"]
    Keys["Keys service:<br/>per user DEK versions"]
    Tokens["Access tokens:<br/>Ed25519 + ML-DSA-65"]
    Worker["Rotation worker<br/>(BullMQ, batches of 500)"]
  end

  Seal -- "TLS 1.3 X25519MLKEM768<br/>envelope {ct1, ct2, iv, ct, tag}" --> Records
  UI -- "GET /kms/public-key" --> KMS
  Records -- open envelope --> KMS
  Records -- "enc:v1 fields + HMAC blind index" --> Mongo[(MongoDB)]
  Keys -- wrapped DEKs --> Mongo
  Keys -- wrap / unwrap --> KMS
  Auth -- "sha256(token) families, Lua" --> Redis[(Redis)]
  Worker -- jobs --> Redis
  Worker -- re-encrypt --> Mongo
  Auth --> Tokens
```

## Quick start

Requirements: Node.js 26.15+ (OpenSSL 3.5+, see `.nvmrc`), Docker with Compose.

```bash
nvm use
npm ci
docker compose up -d                 # MongoDB 8 and Redis 7
npm run certs:dev                    # self-signed cert in packages/api/certs

cp packages/api/.env.example packages/api/.env
# set MASTER_KEY: node -p "crypto.randomBytes(32).toString('base64url')"
# set TLS_CERT_FILE=certs/server.crt and TLS_KEY_FILE=certs/server.key

npm run dev -w @pq-vault/api         # https://localhost:3000
npm run dev -w @pq-vault/web         # http://localhost:5173, proxies the API
```

If ports 27017 or 6379 are already in use, put `MONGO_PORT` and `REDIS_PORT` in a root `.env` file. Compose reads it.

Stop everything with `docker compose down`.

## Scripts

| Command                | Description                                                                         |
| ---------------------- | ----------------------------------------------------------------------------------- |
| `npm run lint`         | ESLint across all packages                                                          |
| `npm run format:check` | Prettier check                                                                      |
| `npm run typecheck`    | TypeScript checks per workspace                                                     |
| `npm test`             | Unit and integration tests (needs Mongo and Redis, see `MONGO_URL` and `REDIS_URL`) |
| `npm run bench`        | Key sizes and speed: ML-KEM/ML-DSA vs X25519/Ed25519                                |
| `npm run certs:dev`    | Generate a local TLS certificate                                                    |
| `npm run tls:check`    | Prove the running API negotiates X25519MLKEM768 with `openssl s_client`             |

## API

| Method | Path                   | Auth           | Description                                        |
| ------ | ---------------------- | -------------- | -------------------------------------------------- |
| GET    | `/kms/public-key`      | none           | Hybrid KMS public key for client envelopes         |
| POST   | `/auth/register`       | none           | Create an account and start a session              |
| POST   | `/auth/login`          | none           | Start a session                                    |
| POST   | `/auth/refresh`        | refresh cookie | Rotate the refresh token and issue an access token |
| POST   | `/auth/logout`         | refresh cookie | Revoke the token family                            |
| POST   | `/records`             | access token   | Store a record from a sealed envelope              |
| GET    | `/records/:id`         | access token   | Read your own record, decrypted                    |
| GET    | `/records?mrn=`        | access token   | Find your records by MRN (blind index)             |
| POST   | `/admin/rotate`        | admin          | Create a new DEK version and enqueue re-encryption |
| GET    | `/admin/rotate/:jobId` | admin          | Rotation job state and progress                    |

Admins are the users whose email is listed in `ADMIN_EMAILS`.

## Cryptography

| Purpose          | Construction                                                                                                                 |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Field encryption | AES-256-GCM, random 12 byte IV, AAD `collection\|docId\|field\|userId`, format `enc:v1:<keyVersion>:A256GCM:<iv>:<ct>:<tag>` |
| Key derivation   | HKDF-SHA256 only, a distinct `info` label per purpose                                                                        |
| DEK wrapping     | ML-KEM-768 + X25519, `kek = HKDF(ss1 \|\| ss2, salt = ct1 \|\| ct2, "pq-vault/dek-wrap/v1")`, AAD `userId\|version`          |
| Client envelope  | Same hybrid KEM with `pq-vault/client-envelope/v1`, AAD bound to the user                                                    |
| Blind index      | `HMAC-SHA256(blindKey, normalize(mrn))`, `blindKey = HKDF(master, salt = userId, "pq-vault/blind-index/v1")`                 |
| Passwords        | Argon2id, m=19456 KiB, t=2, p=1, dummy hash for unknown emails                                                               |
| Refresh tokens   | 32 random bytes, Redis keeps `sha256(token)`, rotated on use, reuse revokes the family (Lua)                                 |
| Access tokens    | `b64(header).b64(payload).b64(sigEd25519).b64(sigMlDsa65)`, both signatures required, 5 minutes                              |
| Transport        | TLS 1.3 only, groups `X25519MLKEM768:X25519`                                                                                 |

## Benchmark

`npm run bench` on Node v26.15.0, OpenSSL 3.5.10, x64. noble is the pure JS implementation the project uses in both browser and server. "native" is OpenSSL through `node:crypto`.

Sizes in bytes:

| Algorithm  | Public key | Secret key | Ciphertext        | Signature |
| ---------- | ---------- | ---------- | ----------------- | --------- |
| X25519     | 32         | 32         | 32 (ephemeral pk) | -         |
| ML-KEM-768 | 1184       | 2400       | 1088              | -         |
| Ed25519    | 32         | 32         | -                 | 64        |
| ML-DSA-65  | 1952       | 4032       | -                 | 3309      |

Time per operation:

| Operation                             | noble (JS) | native (OpenSSL) |
| ------------------------------------- | ---------- | ---------------- |
| X25519 shared secret                  | 1.14 ms    | 36 us            |
| ML-KEM-768 encapsulate                | 115 us     | 31 us            |
| ML-KEM-768 decapsulate                | 137 us     | 49 us            |
| Ed25519 sign                          | 587 us     | 51 us            |
| Ed25519 verify                        | 1.22 ms    | 154 us           |
| ML-DSA-65 sign                        | 1.02 ms    | 785 us           |
| ML-DSA-65 verify                      | 391 us     | 175 us           |
| Hybrid DEK wrap (noble + WebCrypto)   | 1.90 ms    | -                |
| Hybrid DEK unwrap (noble + WebCrypto) | 1.37 ms    | -                |

The post-quantum algorithms are not slow. ML-KEM beats X25519 in JS. They are large, though: a hybrid KEM ciphertext is 1120 bytes instead of 32, and an access token is about 4.7 KB because of the 3309 byte ML-DSA signature.

## Limitations

- **Equality leaks through the blind index.** Records of one user that share an MRN are linkable. Only exact match search works.
- **WebPKI certificates are still classical.** TLS key exchange is post-quantum, but server authentication uses an ECDSA or RSA certificate.
- **A compromised client is out of scope.** The browser sees plaintext before sealing it.
- The API host holds `MASTER_KEY`. A hardware or cloud KMS would reduce the impact of a host compromise.
- There is no rate limiting on login.

## Project layout

```
packages/crypto   pure functions, no I/O, shared by browser and server
packages/api      Fastify: routes, services, repos, jobs, tls
packages/web      React client
docs/             spec, threat model, ADRs
scripts/          dev certificate and TLS check
```

## License

MIT
