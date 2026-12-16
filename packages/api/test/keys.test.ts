import { decodeKemPublicKey, fromBase64Url } from '@pq-vault/crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestContext, type TestContext } from './helpers.ts';

let ctx: TestContext;

beforeAll(async () => {
  ctx = await createTestContext();
});

afterAll(async () => {
  await ctx.close();
});

describe('KMS and envelope keys', () => {
  it('serves the hybrid KMS public key', async () => {
    const res = await ctx.app.inject({ method: 'GET', url: '/kms/public-key' });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.alg).toBe('ML-KEM-768+X25519');
    const key = decodeKemPublicKey(body);
    expect(key.mlkem).toHaveLength(1184);
    expect(key.x25519).toHaveLength(32);
  });

  it('stores only the wrapped DEK and unwraps it again', async () => {
    const { keys, db } = ctx.container;
    const first = await keys.getActive('user-a');
    const again = await keys.getActive('user-a');
    expect(first.version).toBe(1);
    expect(again.dek).toEqual(first.dek);

    const stored = await db.collection('keys').findOne({ userId: 'user-a', version: 1 });
    expect(stored?.status).toBe('active');
    expect(JSON.stringify(stored)).not.toContain(Buffer.from(first.dek).toString('base64url'));
    expect(fromBase64Url(stored?.wrapped.ct1)).toHaveLength(1088);
  });

  it('creates a single first version under concurrency', async () => {
    const results = await Promise.all(
      Array.from({ length: 5 }, () => ctx.container.keys.getActive('user-b')),
    );
    expect(new Set(results.map((r) => r.version))).toEqual(new Set([1]));
    expect(await ctx.container.db.collection('keys').countDocuments({ userId: 'user-b' })).toBe(1);
  });

  it('rotates to a new version and keeps old versions readable', async () => {
    const { keys } = ctx.container;
    const v1 = await keys.getActive('user-c');
    expect(await keys.rotate('user-c')).toEqual({ fromVersion: 1, toVersion: 2 });
    const v2 = await keys.getActive('user-c');
    expect(v2.version).toBe(2);
    expect(v2.dek).not.toEqual(v1.dek);
    expect(await keys.getVersion('user-c', 1)).toEqual(v1.dek);
  });
});
