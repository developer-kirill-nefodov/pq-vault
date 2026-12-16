import { asBuffer, randomBytes } from './encoding.ts';

export const KEY_LENGTH = 32;
export const IV_LENGTH = 12;
export const TAG_LENGTH = 16;

export interface AeadSealed {
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  tag: Uint8Array<ArrayBuffer>;
}

async function importAesKey(key: Uint8Array, usage: 'encrypt' | 'decrypt'): Promise<CryptoKey> {
  if (key.length !== KEY_LENGTH) throw new Error('AES-256-GCM requires a 32-byte key');
  return crypto.subtle.importKey('raw', asBuffer(key), 'AES-GCM', false, [usage]);
}

export async function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<AeadSealed> {
  const iv = randomBytes(IV_LENGTH);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: asBuffer(aad), tagLength: TAG_LENGTH * 8 },
      await importAesKey(key, 'encrypt'),
      asBuffer(plaintext),
    ),
  );
  const split = sealed.length - TAG_LENGTH;
  return { iv, ciphertext: sealed.slice(0, split), tag: sealed.slice(split) };
}

export async function aesGcmDecrypt(
  key: Uint8Array,
  { iv, ciphertext, tag }: AeadSealed,
  aad: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (iv.length !== IV_LENGTH || tag.length !== TAG_LENGTH) throw new DecryptionError();
  const sealed = new Uint8Array(ciphertext.length + TAG_LENGTH);
  sealed.set(ciphertext);
  sealed.set(tag, ciphertext.length);
  try {
    const plaintext = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: asBuffer(aad), tagLength: TAG_LENGTH * 8 },
      await importAesKey(key, 'decrypt'),
      sealed,
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new DecryptionError();
  }
}

export class DecryptionError extends Error {
  constructor() {
    super('Decryption failed');
    this.name = 'DecryptionError';
  }
}
