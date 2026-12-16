import { fromBase64Url, toBase64Url } from '@pq-vault/crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestContext, registerUser, type TestContext } from './helpers.ts';

let ctx: TestContext;
let clock = Date.now();

beforeAll(async () => {
  ctx = await createTestContext({}, { now: () => clock });
});

afterAll(async () => {
  await ctx.close();
});

function corrupt(token: string, index: number): string {
  const parts = token.split('.');
  const bytes = fromBase64Url(parts[index] ?? '');
  bytes[5] = (bytes[5] ?? 0) ^ 0xff;
  parts[index] = toBase64Url(bytes);
  return parts.join('.');
}

function search(token: string) {
  return ctx.app.inject({
    method: 'GET',
    url: '/records?mrn=MRN-1',
    headers: { authorization: `Bearer ${token}` },
  });
}

describe('hybrid signed access tokens', () => {
  it('issues tokens in the b64(header).b64(payload).sigEd25519.sigMlDsa65 format', async () => {
    const { accessToken, userId } = await registerUser(ctx, 'format@example.com');
    const [header, payload] = accessToken.split('.');
    expect(JSON.parse(Buffer.from(header ?? '', 'base64url').toString())).toMatchObject({
      alg: 'Ed25519+ML-DSA-65',
      v: 1,
    });
    const claims = JSON.parse(Buffer.from(payload ?? '', 'base64url').toString());
    expect(claims).toMatchObject({ sub: userId, role: 'user' });
    expect(claims.exp - claims.iat).toBe(300);
    expect((await search(accessToken)).statusCode).toBe(200);
  });

  it('returns 401 when either signature is broken', async () => {
    const { accessToken } = await registerUser(ctx, 'broken@example.com');
    expect((await search(corrupt(accessToken, 2))).statusCode).toBe(401);
    expect((await search(corrupt(accessToken, 3))).statusCode).toBe(401);
  });

  it('returns 401 for a forged role or an expired token', async () => {
    const { accessToken } = await registerUser(ctx, 'forge@example.com');
    const parts = accessToken.split('.');
    const claims = JSON.parse(Buffer.from(parts[1] ?? '', 'base64url').toString());
    parts[1] = Buffer.from(JSON.stringify({ ...claims, role: 'admin' })).toString('base64url');
    expect((await search(parts.join('.'))).statusCode).toBe(401);

    clock += 301_000;
    expect((await search(accessToken)).statusCode).toBe(401);
  });
});
