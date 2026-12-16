import {
  CLIENT_ENVELOPE_INFO,
  decodeKemPublicKey,
  recordEnvelopeAad,
  sealBox,
  utf8,
  type KemPublicKey,
  type SealedBox,
} from '@pq-vault/crypto';
import { api, postJson } from './client.ts';

export interface SensitiveFields {
  diagnosis: string;
  labResults: string;
  mrn: string;
}

export interface RecordView extends SensitiveFields {
  id: string;
  keyVersion: number;
  createdAt: string;
}

export async function fetchKmsPublicKey(): Promise<KemPublicKey> {
  return decodeKemPublicKey(await api('/kms/public-key'));
}

/** Seals the sensitive fields in the browser with ML-KEM-768 + X25519 before they leave the device. */
export function sealRecord(
  publicKey: KemPublicKey,
  userId: string,
  fields: SensitiveFields,
): Promise<SealedBox> {
  return sealBox(
    publicKey,
    utf8(JSON.stringify(fields)),
    recordEnvelopeAad(userId),
    CLIENT_ENVELOPE_INFO,
  );
}

export async function createRecord(userId: string, fields: SensitiveFields): Promise<RecordView> {
  const envelope = await sealRecord(await fetchKmsPublicKey(), userId, fields);
  return postJson('/records', { envelope });
}

export const getRecord = (id: string) => api<RecordView>(`/records/${encodeURIComponent(id)}`);

export const searchRecords = (mrn: string) =>
  api<{ items: RecordView[] }>(`/records?mrn=${encodeURIComponent(mrn)}`).then((res) => res.items);
