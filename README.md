# PQ Vault

A small service that stores medical records with field-level encryption, secure sessions and hybrid post-quantum protection (ML-KEM-768 + X25519, ML-DSA-65 + Ed25519).

The full specification is in [docs/PROJECT.md](docs/PROJECT.md).

## Requirements

- Node.js 26.15.0 or newer (OpenSSL 3.5+), see `.nvmrc`
- Docker with Compose

## Getting started

```bash
nvm use
npm ci
docker compose up -d
npm run dev -w @pq-vault/api
npm run dev -w @pq-vault/web
```

## Scripts

| Command             | Description                     |
| ------------------- | ------------------------------- |
| `npm run lint`      | ESLint across all packages      |
| `npm run typecheck` | TypeScript checks per workspace |
| `npm test`          | Vitest across all packages      |

## Packages

- `packages/crypto`: pure cryptographic functions, no I/O
- `packages/api`: Fastify API (routes, services, repos, jobs, TLS)
- `packages/web`: React client

## License

MIT
