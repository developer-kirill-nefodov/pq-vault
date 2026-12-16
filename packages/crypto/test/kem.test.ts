import nodeCrypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { describe, expect, it } from 'vitest';
import {
  CLIENT_ENVELOPE_INFO,
  fromBase64Url,
  generateKemKeyPair,
  kemKeyPairFromSeeds,
  openBox,
  randomBytes,
  sealBox,
  toBase64Url,
  unwrapDek,
  utf8,
  wrapDek,
  type SealedBox,
} from '../src/index.ts';

function flipFirstByte(box: SealedBox, field: 'ct1' | 'ct2'): SealedBox {
  const bytes = fromBase64Url(box[field]);
  bytes[0] = (bytes[0] ?? 0) ^ 0x01;
  return { ...box, [field]: toBase64Url(bytes) };
}

describe('hybrid KEM', () => {
  it('wraps and unwraps a DEK', async () => {
    const { publicKey, secretKey } = generateKemKeyPair();
    const dek = randomBytes(32);
    const wrapped = await wrapDek(publicKey, dek, 'user-1', 1);
    expect(fromBase64Url(wrapped.ct1)).toHaveLength(1088);
    expect(fromBase64Url(wrapped.ct2)).toHaveLength(32);
    expect(await unwrapDek(secretKey, wrapped, 'user-1', 1)).toEqual(dek);
  });

  it('fails on a tampered ct1 or ct2', async () => {
    const { publicKey, secretKey } = generateKemKeyPair();
    const wrapped = await wrapDek(publicKey, randomBytes(32), 'user-1', 1);
    await expect(
      unwrapDek(secretKey, flipFirstByte(wrapped, 'ct1'), 'user-1', 1),
    ).rejects.toThrow();
    await expect(
      unwrapDek(secretKey, flipFirstByte(wrapped, 'ct2'), 'user-1', 1),
    ).rejects.toThrow();
  });

  it('binds the wrapped DEK to userId, version and purpose', async () => {
    const { publicKey, secretKey } = generateKemKeyPair();
    const wrapped = await wrapDek(publicKey, randomBytes(32), 'user-1', 1);
    await expect(unwrapDek(secretKey, wrapped, 'user-2', 1)).rejects.toThrow();
    await expect(unwrapDek(secretKey, wrapped, 'user-1', 2)).rejects.toThrow();
    await expect(
      openBox(secretKey, wrapped, utf8('user-1|1'), CLIENT_ENVELOPE_INFO),
    ).rejects.toThrow();
  });

  it('fails with a different key pair', async () => {
    const wrapped = await wrapDek(generateKemKeyPair().publicKey, randomBytes(32), 'u', 1);
    await expect(unwrapDek(generateKemKeyPair().secretKey, wrapped, 'u', 1)).rejects.toThrow();
  });

  it('seals and opens a client envelope', async () => {
    const { publicKey, secretKey } = generateKemKeyPair();
    const box = await sealBox(publicKey, utf8('{"mrn":"MRN1"}'), utf8('aad'), CLIENT_ENVELOPE_INFO);
    expect(
      new TextDecoder().decode(await openBox(secretKey, box, utf8('aad'), CLIENT_ENVELOPE_INFO)),
    ).toBe('{"mrn":"MRN1"}');
  });
});

describe('ML-KEM-768 interoperability with native Node (OpenSSL 3.5)', () => {
  it('derives the same public key from the same seed', () => {
    const seed = randomBytes(64);
    const native = nodeCrypto.createPrivateKey({
      key: Buffer.from(seed),
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-768',
    });
    const nativePublic = nodeCrypto.createPublicKey(native).export({ format: 'raw-public' });
    const noble = kemKeyPairFromSeeds(seed, randomBytes(32));
    expect(new Uint8Array(nativePublic)).toEqual(noble.publicKey.mlkem);
  });

  it('agrees on the shared secret in both directions', () => {
    const seed = randomBytes(64);
    const native = nodeCrypto.createPrivateKey({
      key: Buffer.from(seed),
      format: 'raw-seed',
      asymmetricKeyType: 'ml-kem-768',
    });
    const noble = ml_kem768.keygen(seed);

    const toNoble = nodeCrypto.encapsulate(nodeCrypto.createPublicKey(native));
    expect(ml_kem768.decapsulate(toNoble.ciphertext, noble.secretKey)).toEqual(
      new Uint8Array(toNoble.sharedKey),
    );

    const toNative = ml_kem768.encapsulate(noble.publicKey);
    expect(new Uint8Array(nodeCrypto.decapsulate(native, toNative.cipherText))).toEqual(
      toNative.sharedSecret,
    );
  });
});
