import { CLIENT_ENVELOPE_INFO, decodeKemPublicKey, sealBox, utf8 } from '@pq-vault/crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clientEnvelopeAad } from '../src/services/kms.service.ts';
import { createTestContext, registerUser, type TestContext } from './helpers.ts';

let ctx: TestContext;
type User = Awaited<ReturnType<typeof registerUser>>;
const users: Record<string, User> = {};

beforeAll(async () => {
  ctx = await createTestContext();
  for (const name of ['alice', 'bob', 'carol', 'dave', 'erin']) {
    users[name] = await registerUser(ctx, `${name}@example.com`);
  }
});

afterAll(async () => {
  await ctx.close();
});

function user(name: string): User {
  const found = users[name];
  if (!found) throw new Error(`Unknown user ${name}`);
  return found;
}

const auth = (name: string) => ({ authorization: `Bearer ${user(name).accessToken}` });

async function envelopeFor(userId: string, fields: unknown) {
  const res = await ctx.app.inject({ method: 'GET', url: '/kms/public-key' });
  const publicKey = decodeKemPublicKey(res.json());
  return sealBox(
    publicKey,
    utf8(JSON.stringify(fields)),
    clientEnvelopeAad(userId),
    CLIENT_ENVELOPE_INFO,
  );
}

async function createRecord(name: string, fields: Record<string, string>) {
  return ctx.app.inject({
    method: 'POST',
    url: '/records',
    headers: auth(name),
    payload: { envelope: await envelopeFor(user(name).userId, fields) },
  });
}

const sample = { diagnosis: 'Hypertension stage 1', labResults: 'BP 142/91', mrn: 'MRN-0042' };

describe('records API', () => {
  it('requires authentication', async () => {
    const res = await ctx.app.inject({ method: 'GET', url: '/records?mrn=MRN-0042' });
    expect(res.statusCode).toBe(401);
  });

  it('creates a record and reads it back decrypted for the owner only', async () => {
    const created = await createRecord('alice', sample);
    expect(created.statusCode).toBe(201);
    const { id } = created.json();

    const read = await ctx.app.inject({
      method: 'GET',
      url: `/records/${id}`,
      headers: auth('alice'),
    });
    expect(read.statusCode).toBe(200);
    expect(read.headers['cache-control']).toBe('no-store');
    expect(read.json()).toMatchObject({ id, keyVersion: 1, ...sample });

    const other = await ctx.app.inject({
      method: 'GET',
      url: `/records/${id}`,
      headers: auth('bob'),
    });
    expect(other.statusCode).toBe(404);
  });

  it('stores sensitive fields encrypted and never the plaintext MRN', async () => {
    const { id } = (await createRecord('carol', sample)).json();
    const raw = await ctx.container.db
      .collection('records')
      .findOne({ ownerId: user('carol').userId });
    expect(raw?._id.toHexString()).toBe(id);
    for (const field of ['diagnosis', 'labResults', 'mrn']) {
      expect(raw?.[field]).toMatch(/^enc:v1:1:A256GCM:/);
    }
    const serialized = JSON.stringify(raw);
    expect(serialized).not.toContain('MRN-0042');
    expect(serialized).not.toContain('Hypertension');
  });

  it('finds records by MRN through the blind index', async () => {
    await createRecord('dave', sample);
    await createRecord('dave', { ...sample, mrn: 'MRN-9999' });
    await createRecord('erin', sample);

    const res = await ctx.app.inject({
      method: 'GET',
      url: '/records?mrn=mrn-0042',
      headers: auth('dave'),
    });
    expect(res.statusCode).toBe(200);
    const { items } = res.json();
    expect(items).toHaveLength(1);
    expect(items[0].mrn).toBe('MRN-0042');

    const indexes = await ctx.container.db.collection('records').indexes();
    expect(indexes.some((index) => 'mrnIndex' in index.key)).toBe(true);
  });

  it('rejects an envelope sealed for another user and invalid bodies', async () => {
    const stolen = await ctx.app.inject({
      method: 'POST',
      url: '/records',
      headers: auth('alice'),
      payload: { envelope: await envelopeFor(user('bob').userId, sample) },
    });
    expect(stolen.statusCode).toBe(400);
    expect(stolen.json().error).toBe('invalid_envelope');

    expect((await createRecord('alice', { ...sample, mrn: 'x' })).statusCode).toBe(400);

    const invalidBody = await ctx.app.inject({
      method: 'POST',
      url: '/records',
      headers: auth('alice'),
      payload: { envelope: { v: 1 } },
    });
    expect(invalidBody.statusCode).toBe(400);
  });
});
