import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { connect, type ConnectionOptions } from 'node:tls';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestContext, type TestContext } from './helpers.ts';

let ctx: TestContext;
let certDir: string;
let port: number;

beforeAll(async () => {
  certDir = mkdtempSync(join(tmpdir(), 'pq-vault-tls-'));
  execFileSync('sh', ['scripts/gen-dev-cert.sh', certDir], {
    cwd: join(import.meta.dirname, '../../..'),
  });
  ctx = await createTestContext({
    TLS_CERT_FILE: join(certDir, 'server.crt'),
    TLS_KEY_FILE: join(certDir, 'server.key'),
  });
  await ctx.app.listen({ host: '127.0.0.1', port: 0 });
  const address = ctx.app.server.address();
  port = typeof address === 'object' && address ? address.port : 0;
});

afterAll(async () => {
  await ctx.close();
  rmSync(certDir, { recursive: true, force: true });
});

function handshake(options: ConnectionOptions) {
  return new Promise<{ protocol: string | null; group: string | undefined }>((resolve, reject) => {
    const socket = connect(
      { host: '127.0.0.1', port, rejectUnauthorized: false, ...options },
      () => {
        const info = socket.getEphemeralKeyInfo();
        const result = {
          protocol: socket.getProtocol(),
          group: info && 'name' in info ? info.name : undefined,
        };
        socket.end();
        resolve(result);
      },
    );
    socket.on('error', reject);
  });
}

describe('TLS', () => {
  it('negotiates TLS 1.3 with the X25519MLKEM768 hybrid group', async () => {
    expect(await handshake({ ecdhCurve: 'X25519MLKEM768:X25519' })).toEqual({
      protocol: 'TLSv1.3',
      group: 'X25519MLKEM768',
    });
  });

  it('falls back to X25519 for classical clients', async () => {
    expect((await handshake({ ecdhCurve: 'X25519' })).group).toBe('X25519');
  });

  it('refuses TLS 1.2 and groups outside the allow list', async () => {
    await expect(handshake({ maxVersion: 'TLSv1.2' })).rejects.toThrow();
    await expect(handshake({ ecdhCurve: 'P-256' })).rejects.toThrow();
  });
});
