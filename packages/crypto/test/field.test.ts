import { describe, expect, it } from 'vitest';
import {
  decryptField,
  deriveFieldKey,
  encryptField,
  fromBase64Url,
  parseEncryptedField,
  randomBytes,
  toBase64Url,
  type FieldContext,
} from '../src/index.ts';

const context: FieldContext = {
  collection: 'records',
  docId: 'doc-1',
  field: 'diagnosis',
  userId: 'user-1',
};

function replacePart(value: string, index: number, mutate: (bytes: Uint8Array) => void): string {
  const parts = value.split(':');
  const bytes = fromBase64Url(parts[index] ?? '');
  mutate(bytes);
  parts[index] = toBase64Url(bytes);
  return parts.join(':');
}

describe('field encryption', () => {
  it('round-trips a value in the enc:v1 format', async () => {
    const key = await deriveFieldKey(randomBytes(32));
    const value = await encryptField(key, 3, 'Type 2 diabetes', context);
    expect(value).toMatch(/^enc:v1:3:A256GCM:[\w-]{16}:[\w-]+:[\w-]{22}$/);
    expect(parseEncryptedField(value).keyVersion).toBe(3);
    await expect(decryptField(key, value, context)).resolves.toBe('Type 2 diabetes');
  });

  it('rejects a changed ciphertext byte, tag or IV', async () => {
    const key = await deriveFieldKey(randomBytes(32));
    const value = await encryptField(key, 1, 'secret', context);
    for (const index of [4, 5, 6]) {
      const tampered = replacePart(value, index, (bytes) => {
        bytes[0] = (bytes[0] ?? 0) ^ 0x01;
      });
      await expect(decryptField(key, tampered, context)).rejects.toThrow('Decryption failed');
    }
  });

  it('rejects a different AAD', async () => {
    const key = await deriveFieldKey(randomBytes(32));
    const value = await encryptField(key, 1, 'secret', context);
    for (const change of [
      { collection: 'other' },
      { docId: 'doc-2' },
      { field: 'mrn' },
      { userId: 'user-2' },
    ]) {
      await expect(decryptField(key, value, { ...context, ...change })).rejects.toThrow(
        'Decryption failed',
      );
    }
  });

  it('rejects a wrong key and malformed values', async () => {
    const value = await encryptField(await deriveFieldKey(randomBytes(32)), 1, 'secret', context);
    await expect(
      decryptField(await deriveFieldKey(randomBytes(32)), value, context),
    ).rejects.toThrow();
    await expect(
      decryptField(randomBytes(32), value.replace('A256GCM', 'A128GCM'), context),
    ).rejects.toThrow();
    await expect(
      decryptField(randomBytes(32), 'enc:v1:0:A256GCM:a:b:c', context),
    ).rejects.toThrow();
  });

  it('uses a unique IV across 10k encryptions', async () => {
    const key = await deriveFieldKey(randomBytes(32));
    const ivs = new Set<string>();
    for (let i = 0; i < 10_000; i++) {
      ivs.add((await encryptField(key, 1, 'x', context)).split(':')[4] ?? '');
    }
    expect(ivs.size).toBe(10_000);
  });
});
