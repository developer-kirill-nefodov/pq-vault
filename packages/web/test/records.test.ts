import {
  CLIENT_ENVELOPE_INFO,
  fromUtf8,
  generateKemKeyPair,
  openBox,
  recordEnvelopeAad,
} from '@pq-vault/crypto';
import { describe, expect, it } from 'vitest';
import { sealRecord } from '../src/api/records.ts';

describe('client envelope', () => {
  it('seals fields that only the KMS key pair can open for the same user', async () => {
    const { publicKey, secretKey } = generateKemKeyPair();
    const fields = { diagnosis: 'Asthma', labResults: 'FEV1 72%', mrn: 'MRN-7' };
    const box = await sealRecord(publicKey, 'user-1', fields);
    expect(JSON.stringify(box)).not.toContain('Asthma');

    const opened = await openBox(secretKey, box, recordEnvelopeAad('user-1'), CLIENT_ENVELOPE_INFO);
    expect(JSON.parse(fromUtf8(opened))).toEqual(fields);
    await expect(
      openBox(secretKey, box, recordEnvelopeAad('user-2'), CLIENT_ENVELOPE_INFO),
    ).rejects.toThrow();
  });
});
