import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { reencryptRecords, ROTATION_BATCH_SIZE } from '../src/jobs/rotation.ts';
import { createTestContext, registerUser, type TestContext } from './helpers.ts';

let ctx: TestContext;
let admin: Awaited<ReturnType<typeof registerUser>>;
let owner: Awaited<ReturnType<typeof registerUser>>;

const RECORD_COUNT = ROTATION_BATCH_SIZE * 2 + 37;

beforeAll(async () => {
  ctx = await createTestContext({ ADMIN_EMAILS: 'root@example.com' });
  admin = await registerUser(ctx, 'root@example.com');
  owner = await registerUser(ctx, 'owner@example.com');
  for (let start = 0; start < RECORD_COUNT; start += 100) {
    await Promise.all(
      Array.from({ length: Math.min(100, RECORD_COUNT - start) }, (_, i) =>
        ctx.container.records.createFromFields(owner.userId, {
          diagnosis: `Diagnosis ${start + i}`,
          labResults: `Lab ${start + i}`,
          mrn: `MRN-${String(start + i).padStart(5, '0')}`,
        }),
      ),
    );
  }
}, 60_000);

afterAll(async () => {
  await ctx.close();
});

const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

describe('key rotation', () => {
  it('is restricted to admins', async () => {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/admin/rotate',
      headers: bearer(owner.accessToken),
      payload: { userId: owner.userId },
    });
    expect(res.statusCode).toBe(403);
  });

  it('rotates every record to the new key version in batches', async () => {
    const rotate = await ctx.app.inject({
      method: 'POST',
      url: '/admin/rotate',
      headers: bearer(admin.accessToken),
      payload: { userId: owner.userId },
    });
    expect(rotate.statusCode).toBe(202);
    const { jobId, fromVersion, toVersion } = rotate.json();
    expect({ fromVersion, toVersion }).toEqual({ fromVersion: 1, toVersion: 2 });

    const fresh = await ctx.container.records.createFromFields(owner.userId, {
      diagnosis: 'Written during rotation',
      labResults: '',
      mrn: 'MRN-NEW01',
    });
    expect(fresh.keyVersion).toBe(2);

    const stillReadable = await ctx.app.inject({
      method: 'GET',
      url: '/records?mrn=MRN-00000',
      headers: bearer(owner.accessToken),
    });
    expect(stillReadable.json().items[0].diagnosis).toBe('Diagnosis 0');

    expect(await ctx.container.rotation.waitFor(jobId)).toEqual({
      processed: RECORD_COUNT,
      total: RECORD_COUNT,
    });

    const status = await ctx.app.inject({
      method: 'GET',
      url: `/admin/rotate/${jobId}`,
      headers: bearer(admin.accessToken),
    });
    expect(status.json()).toMatchObject({
      state: 'completed',
      progress: { processed: RECORD_COUNT, total: RECORD_COUNT },
    });

    const records = ctx.container.db.collection('records');
    expect(await records.countDocuments({ ownerId: owner.userId, keyVersion: { $ne: 2 } })).toBe(0);
    for (const doc of await records.find({ ownerId: owner.userId }).toArray()) {
      expect(doc.mrn).toMatch(/^enc:v1:2:/);
    }

    const sample = await ctx.app.inject({
      method: 'GET',
      url: '/records?mrn=MRN-00777',
      headers: bearer(owner.accessToken),
    });
    expect(sample.json().items[0]).toMatchObject({
      diagnosis: 'Diagnosis 777',
      labResults: 'Lab 777',
      keyVersion: 2,
    });

    const keys = await ctx.container.db
      .collection('keys')
      .find({ userId: owner.userId })
      .sort({ version: 1 })
      .toArray();
    expect(keys.map((k) => k.status)).toEqual(['retiring', 'active']);
  }, 60_000);

  it('is idempotent when the job runs again', async () => {
    const { container } = ctx;
    const result = await reencryptRecords({ userId: owner.userId, toVersion: 2 }, container);
    expect(result).toEqual({ processed: 0, total: 0 });
  });
});
