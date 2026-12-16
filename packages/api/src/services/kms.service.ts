import {
  CLIENT_ENVELOPE_INFO,
  concatBytes,
  deriveBlindKey,
  encodeKemPublicKey,
  hkdf,
  kemKeyPairFromSeeds,
  openBox,
  toBase64Url,
  unwrapDek,
  utf8,
  wrapDek,
  type KemKeyPair,
  type SealedBox,
} from '@pq-vault/crypto';

export function clientEnvelopeAad(userId: string): Uint8Array {
  return utf8(`pq-vault/records|${userId}`);
}

/**
 * Local KMS: the hybrid ML-KEM-768 + X25519 key pair is derived from the master key,
 * so the master key is the only secret the deployment has to provide.
 */
export class KmsService {
  readonly kid: string;
  private readonly masterKey: Uint8Array;
  private readonly keyPair: KemKeyPair;

  private constructor(masterKey: Uint8Array, keyPair: KemKeyPair, kid: string) {
    this.masterKey = masterKey;
    this.keyPair = keyPair;
    this.kid = kid;
  }

  static async create(masterKey: Uint8Array): Promise<KmsService> {
    const keyPair = kemKeyPairFromSeeds(
      await hkdf({ ikm: masterKey, info: 'pq-vault/kms/ml-kem-768/v1', length: 64 }),
      await hkdf({ ikm: masterKey, info: 'pq-vault/kms/x25519/v1' }),
    );
    const digest = await crypto.subtle.digest(
      'SHA-256',
      concatBytes(keyPair.publicKey.mlkem, keyPair.publicKey.x25519),
    );
    return new KmsService(masterKey, keyPair, toBase64Url(new Uint8Array(digest).slice(0, 12)));
  }

  publicKey() {
    return { kid: this.kid, ...encodeKemPublicKey(this.keyPair.publicKey) };
  }

  wrapDek(dek: Uint8Array, userId: string, version: number): Promise<SealedBox> {
    return wrapDek(this.keyPair.publicKey, dek, userId, version);
  }

  unwrapDek(wrapped: SealedBox, userId: string, version: number): Promise<Uint8Array> {
    return unwrapDek(this.keyPair.secretKey, wrapped, userId, version);
  }

  openClientEnvelope(box: SealedBox, userId: string): Promise<Uint8Array> {
    return openBox(this.keyPair.secretKey, box, clientEnvelopeAad(userId), CLIENT_ENVELOPE_INFO);
  }

  blindKey(userId: string): Promise<Uint8Array> {
    return deriveBlindKey(this.masterKey, userId);
  }
}
