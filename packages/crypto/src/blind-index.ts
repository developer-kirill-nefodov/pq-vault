import { asBuffer, toBase64Url, utf8 } from './encoding.ts';
import { hkdf } from './hkdf.ts';

const BLIND_INDEX_INFO = 'pq-vault/blind-index/v1';

export function normalizeForIndex(value: string): string {
  return value.normalize('NFKC').replace(/\s+/g, '').toUpperCase();
}

/** Derives the blind index key, scoped per user so equal values do not link across users. */
export function deriveBlindKey(
  masterKey: Uint8Array,
  userId: string,
): Promise<Uint8Array<ArrayBuffer>> {
  return hkdf({ ikm: masterKey, salt: utf8(userId), info: BLIND_INDEX_INFO });
}

export async function blindIndex(blindKey: Uint8Array, value: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    asBuffer(blindKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return toBase64Url(
    new Uint8Array(await crypto.subtle.sign('HMAC', key, utf8(normalizeForIndex(value)))),
  );
}
