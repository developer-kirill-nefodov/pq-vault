import { aesGcmDecrypt, aesGcmEncrypt, DecryptionError } from './aead.ts';
import { fromBase64Url, fromUtf8, toBase64Url, utf8 } from './encoding.ts';
import { hkdf } from './hkdf.ts';

const PREFIX = 'enc';
const FORMAT_VERSION = 'v1';
const ALGORITHM = 'A256GCM';
const FIELD_KEY_INFO = 'pq-vault/field-key/v1';

export interface FieldContext {
  collection: string;
  docId: string;
  field: string;
  userId: string;
}

export interface EncryptedFieldParts {
  keyVersion: number;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  tag: Uint8Array<ArrayBuffer>;
}

export function fieldAad({ collection, docId, field, userId }: FieldContext): Uint8Array {
  for (const part of [collection, docId, field, userId]) {
    if (part.length === 0 || part.includes('|')) throw new Error('Invalid AAD component');
  }
  return utf8(`${collection}|${docId}|${field}|${userId}`);
}

/** Derives the field encryption key from a user's DEK. */
export function deriveFieldKey(dek: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return hkdf({ ikm: dek, info: FIELD_KEY_INFO });
}

export function parseEncryptedField(value: string): EncryptedFieldParts {
  const parts = value.split(':');
  const [prefix, version, keyVersion, algorithm, iv, ciphertext, tag] = parts;
  if (
    parts.length !== 7 ||
    prefix !== PREFIX ||
    version !== FORMAT_VERSION ||
    algorithm !== ALGORITHM ||
    keyVersion === undefined ||
    !/^[1-9]\d*$/.test(keyVersion) ||
    iv === undefined ||
    ciphertext === undefined ||
    tag === undefined
  ) {
    throw new DecryptionError();
  }
  try {
    return {
      keyVersion: Number(keyVersion),
      iv: fromBase64Url(iv),
      ciphertext: fromBase64Url(ciphertext),
      tag: fromBase64Url(tag),
    };
  } catch {
    throw new DecryptionError();
  }
}

/** Encrypts one field value into `enc:v1:<keyVersion>:A256GCM:<iv>:<ct>:<tag>`. */
export async function encryptField(
  fieldKey: Uint8Array,
  keyVersion: number,
  plaintext: string,
  context: FieldContext,
): Promise<string> {
  if (!Number.isSafeInteger(keyVersion) || keyVersion < 1) throw new Error('Invalid key version');
  const { iv, ciphertext, tag } = await aesGcmEncrypt(fieldKey, utf8(plaintext), fieldAad(context));
  return [
    PREFIX,
    FORMAT_VERSION,
    keyVersion,
    ALGORITHM,
    toBase64Url(iv),
    toBase64Url(ciphertext),
    toBase64Url(tag),
  ].join(':');
}

export async function decryptField(
  fieldKey: Uint8Array,
  value: string,
  context: FieldContext,
): Promise<string> {
  const parts = parseEncryptedField(value);
  return fromUtf8(await aesGcmDecrypt(fieldKey, parts, fieldAad(context)));
}
