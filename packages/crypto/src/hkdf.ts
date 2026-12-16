import { asBuffer, utf8 } from './encoding.ts';

export interface HkdfParams {
  ikm: Uint8Array;
  salt?: Uint8Array;
  info: string;
  length?: number;
}

/** HKDF-SHA256 (RFC 5869). The only way keys are derived in this project. */
export async function hkdf({
  ikm,
  salt,
  info,
  length = 32,
}: HkdfParams): Promise<Uint8Array<ArrayBuffer>> {
  const baseKey = await crypto.subtle.importKey('raw', asBuffer(ikm), 'HKDF', false, [
    'deriveBits',
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: asBuffer(salt ?? new Uint8Array(0)), info: utf8(info) },
    baseKey,
    length * 8,
  );
  return new Uint8Array(bits);
}
