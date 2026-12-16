import { x25519 } from '@noble/curves/ed25519.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { aesGcmDecrypt, aesGcmEncrypt, DecryptionError } from './aead.ts';
import { concatBytes, fromBase64Url, toBase64Url, utf8 } from './encoding.ts';
import { hkdf } from './hkdf.ts';

export const KEM_ALGORITHM = 'ML-KEM-768+X25519';
export const DEK_WRAP_INFO = 'pq-vault/dek-wrap/v1';
export const CLIENT_ENVELOPE_INFO = 'pq-vault/client-envelope/v1';

const ML_KEM_SEED_LENGTH = 64;
const X25519_KEY_LENGTH = 32;

export interface KemPublicKey {
  mlkem: Uint8Array;
  x25519: Uint8Array;
}

export interface KemKeyPair {
  publicKey: KemPublicKey;
  secretKey: { mlkem: Uint8Array; x25519: Uint8Array };
}

export interface HybridCiphertext {
  ct1: Uint8Array;
  ct2: Uint8Array;
}

/** Sealed payload: KEM ciphertexts plus AES-256-GCM output, all base64url. */
export interface SealedBox {
  v: 1;
  ct1: string;
  ct2: string;
  iv: string;
  ciphertext: string;
  tag: string;
}

export function kemKeyPairFromSeeds(
  mlkemSeed: Uint8Array,
  x25519SecretKey: Uint8Array,
): KemKeyPair {
  if (mlkemSeed.length !== ML_KEM_SEED_LENGTH || x25519SecretKey.length !== X25519_KEY_LENGTH) {
    throw new Error('Invalid KEM seed length');
  }
  const mlkem = ml_kem768.keygen(mlkemSeed);
  return {
    publicKey: { mlkem: mlkem.publicKey, x25519: x25519.getPublicKey(x25519SecretKey) },
    secretKey: { mlkem: mlkem.secretKey, x25519: x25519SecretKey },
  };
}

export function generateKemKeyPair(): KemKeyPair {
  return kemKeyPairFromSeeds(
    crypto.getRandomValues(new Uint8Array(ML_KEM_SEED_LENGTH)),
    x25519.utils.randomSecretKey(),
  );
}

function combine(ss1: Uint8Array, ss2: Uint8Array, { ct1, ct2 }: HybridCiphertext, info: string) {
  return hkdf({ ikm: concatBytes(ss1, ss2), salt: concatBytes(ct1, ct2), info });
}

/** Hybrid KEM: kek = HKDF(ss_mlkem || ss_x25519, salt = ct1 || ct2, info). */
export async function hybridEncapsulate(publicKey: KemPublicKey, info: string) {
  const { cipherText: ct1, sharedSecret: ss1 } = ml_kem768.encapsulate(publicKey.mlkem);
  const ephemeral = x25519.utils.randomSecretKey();
  const ct2 = x25519.getPublicKey(ephemeral);
  const ss2 = x25519.getSharedSecret(ephemeral, publicKey.x25519);
  const ciphertext = { ct1, ct2 };
  return { ciphertext, key: await combine(ss1, ss2, ciphertext, info) };
}

export async function hybridDecapsulate(
  secretKey: KemKeyPair['secretKey'],
  ciphertext: HybridCiphertext,
  info: string,
) {
  try {
    const ss1 = ml_kem768.decapsulate(ciphertext.ct1, secretKey.mlkem);
    const ss2 = x25519.getSharedSecret(secretKey.x25519, ciphertext.ct2);
    return await combine(ss1, ss2, ciphertext, info);
  } catch {
    throw new DecryptionError();
  }
}

export async function sealBox(
  publicKey: KemPublicKey,
  plaintext: Uint8Array,
  aad: Uint8Array,
  info: string,
): Promise<SealedBox> {
  const { ciphertext, key } = await hybridEncapsulate(publicKey, info);
  const sealed = await aesGcmEncrypt(key, plaintext, aad);
  return {
    v: 1,
    ct1: toBase64Url(ciphertext.ct1),
    ct2: toBase64Url(ciphertext.ct2),
    iv: toBase64Url(sealed.iv),
    ciphertext: toBase64Url(sealed.ciphertext),
    tag: toBase64Url(sealed.tag),
  };
}

export async function openBox(
  secretKey: KemKeyPair['secretKey'],
  box: SealedBox,
  aad: Uint8Array,
  info: string,
): Promise<Uint8Array<ArrayBuffer>> {
  let parts;
  try {
    parts = {
      ct1: fromBase64Url(box.ct1),
      ct2: fromBase64Url(box.ct2),
      iv: fromBase64Url(box.iv),
      ciphertext: fromBase64Url(box.ciphertext),
      tag: fromBase64Url(box.tag),
    };
  } catch {
    throw new DecryptionError();
  }
  if (box.v !== 1) throw new DecryptionError();
  const key = await hybridDecapsulate(secretKey, { ct1: parts.ct1, ct2: parts.ct2 }, info);
  return aesGcmDecrypt(key, { iv: parts.iv, ciphertext: parts.ciphertext, tag: parts.tag }, aad);
}

/** AAD for record envelopes: binds the sealed fields to the user who submits them. */
export function recordEnvelopeAad(userId: string): Uint8Array {
  return utf8(`pq-vault/records|${userId}`);
}

export function dekAad(userId: string, version: number): Uint8Array {
  return utf8(`${userId}|${version}`);
}

/** Wraps a DEK to the KMS public key, bound to userId and key version. */
export function wrapDek(publicKey: KemPublicKey, dek: Uint8Array, userId: string, version: number) {
  return sealBox(publicKey, dek, dekAad(userId, version), DEK_WRAP_INFO);
}

export function unwrapDek(
  secretKey: KemKeyPair['secretKey'],
  wrapped: SealedBox,
  userId: string,
  version: number,
) {
  return openBox(secretKey, wrapped, dekAad(userId, version), DEK_WRAP_INFO);
}

export function encodeKemPublicKey(publicKey: KemPublicKey) {
  return {
    alg: KEM_ALGORITHM,
    mlkem: toBase64Url(publicKey.mlkem),
    x25519: toBase64Url(publicKey.x25519),
  };
}

export function decodeKemPublicKey(encoded: {
  alg: string;
  mlkem: string;
  x25519: string;
}): KemPublicKey {
  if (encoded.alg !== KEM_ALGORITHM) throw new Error('Unsupported KEM algorithm');
  return { mlkem: fromBase64Url(encoded.mlkem), x25519: fromBase64Url(encoded.x25519) };
}
