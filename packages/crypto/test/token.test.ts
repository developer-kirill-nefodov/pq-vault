import nodeCrypto from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { describe, expect, it } from 'vitest';
import {
  fromBase64Url,
  generateSigningKeyPair,
  randomBytes,
  signingKeyPairFromSeeds,
  signToken,
  toBase64Url,
  verifyToken,
} from '../src/index.ts';

const keyPair = generateSigningKeyPair();
const resolve = (kid: string) => (kid === 'k1' ? keyPair.publicKey : undefined);

function corruptSegment(token: string, index: number): string {
  const parts = token.split('.');
  const bytes = fromBase64Url(parts[index] ?? '');
  bytes[10] = (bytes[10] ?? 0) ^ 0x01;
  parts[index] = toBase64Url(bytes);
  return parts.join('.');
}

describe('hybrid signed tokens', () => {
  it('has the expected format and verifies', () => {
    const token = signToken({ sub: 'u1' }, keyPair, 'k1');
    const [header, , sigEd, sigMlDsa] = token.split('.');
    expect(JSON.parse(Buffer.from(header ?? '', 'base64url').toString())).toEqual({
      alg: 'Ed25519+ML-DSA-65',
      kid: 'k1',
      v: 1,
    });
    expect(fromBase64Url(sigEd ?? '')).toHaveLength(64);
    expect(fromBase64Url(sigMlDsa ?? '')).toHaveLength(3309);
    expect(verifyToken(token, resolve)).toEqual({ sub: 'u1' });
  });

  it('rejects the token when either signature is broken', () => {
    const token = signToken({ sub: 'u1' }, keyPair, 'k1');
    expect(() => verifyToken(corruptSegment(token, 2), resolve)).toThrow('bad signature');
    expect(() => verifyToken(corruptSegment(token, 3), resolve)).toThrow('bad signature');
  });

  it('rejects a changed payload, unknown kid and stripped signatures', () => {
    const token = signToken({ sub: 'u1' }, keyPair, 'k1');
    const parts = token.split('.');
    const forged = [parts[0], toBase64Url(Buffer.from('{"sub":"admin"}')), parts[2], parts[3]].join(
      '.',
    );
    expect(() => verifyToken(forged, resolve)).toThrow('bad signature');
    expect(() => verifyToken(signToken({}, keyPair, 'k2'), resolve)).toThrow('unknown key id');
    expect(() => verifyToken(parts.slice(0, 3).join('.'), resolve)).toThrow();
    expect(() => verifyToken(`${parts[0]}.${parts[1]}.${parts[2]}.`, resolve)).toThrow();
  });

  it('rejects a token signed by another key pair', () => {
    const other = generateSigningKeyPair();
    expect(() => verifyToken(signToken({}, other, 'k1'), resolve)).toThrow('bad signature');
  });
});

describe('ML-DSA-65 interoperability with native Node (OpenSSL 3.5)', () => {
  it('derives the same public key and accepts native signatures', () => {
    const seed = randomBytes(32);
    const native = nodeCrypto.createPrivateKey({
      key: Buffer.from(seed),
      format: 'raw-seed',
      asymmetricKeyType: 'ml-dsa-65',
    });
    const nativePublic = new Uint8Array(
      nodeCrypto.createPublicKey(native).export({ format: 'raw-public' }),
    );
    const noble = signingKeyPairFromSeeds(randomBytes(32), seed);
    expect(nativePublic).toEqual(noble.publicKey.mldsa);

    const message = Buffer.from('interop');
    const signature = nodeCrypto.sign(null, message, native);
    expect(ml_dsa65.verify(signature, message, nativePublic)).toBe(true);
  });
});
