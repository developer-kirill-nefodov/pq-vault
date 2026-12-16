import {
  blindIndex,
  decryptField,
  deriveFieldKey,
  encryptField,
  fromUtf8,
  type SealedBox,
} from '@pq-vault/crypto';
import { ObjectId } from 'mongodb';
import { z } from 'zod';
import { HttpError, notFound } from '../http/errors.ts';
import {
  SENSITIVE_FIELDS,
  type RecordDocument,
  type RecordsRepo,
  type SensitiveField,
} from '../repos/records.repo.ts';
import type { KeysService } from './keys.service.ts';
import type { KmsService } from './kms.service.ts';

export const COLLECTION = 'records';

export const sensitiveFieldsSchema = z.strictObject({
  diagnosis: z.string().trim().min(1).max(10_000),
  labResults: z.string().max(50_000),
  mrn: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9-]{4,32}$/),
});

export type SensitiveFields = z.infer<typeof sensitiveFieldsSchema>;

export interface RecordView extends SensitiveFields {
  id: string;
  keyVersion: number;
  createdAt: string;
}

export function fieldContext(doc: Pick<RecordDocument, '_id' | 'ownerId'>, field: SensitiveField) {
  return { collection: COLLECTION, docId: doc._id.toHexString(), field, userId: doc.ownerId };
}

function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(fromUtf8(bytes));
  } catch {
    throw new HttpError(400, 'invalid_envelope');
  }
}

export class RecordsService {
  private readonly repo: RecordsRepo;
  private readonly keys: KeysService;
  private readonly kms: KmsService;

  constructor(repo: RecordsRepo, keys: KeysService, kms: KmsService) {
    this.repo = repo;
    this.keys = keys;
    this.kms = kms;
  }

  /** Opens the client envelope and stores every sensitive field encrypted with the user's active DEK. */
  async create(userId: string, envelope: SealedBox): Promise<RecordView> {
    const plaintext = await this.kms.openClientEnvelope(envelope, userId);
    return this.createFromFields(userId, sensitiveFieldsSchema.parse(parseJson(plaintext)));
  }

  async createFromFields(userId: string, fields: SensitiveFields): Promise<RecordView> {
    const { version, dek } = await this.keys.getActive(userId);
    const now = new Date();
    const base = { _id: new ObjectId(), ownerId: userId };
    const doc: RecordDocument = {
      ...base,
      ...(await this.encrypt(base, fields, version, dek)),
      keyVersion: version,
      mrnIndex: await blindIndex(await this.kms.blindKey(userId), fields.mrn),
      createdAt: now,
      updatedAt: now,
    };
    await this.repo.insert(doc);
    return this.toView(doc, fields);
  }

  async encrypt(
    doc: Pick<RecordDocument, '_id' | 'ownerId'>,
    fields: SensitiveFields,
    version: number,
    dek: Uint8Array,
  ): Promise<Record<SensitiveField, string>> {
    const fieldKey = await deriveFieldKey(dek);
    const encrypted = {} as Record<SensitiveField, string>;
    for (const field of SENSITIVE_FIELDS) {
      encrypted[field] = await encryptField(
        fieldKey,
        version,
        fields[field],
        fieldContext(doc, field),
      );
    }
    return encrypted;
  }

  async get(userId: string, id: string): Promise<RecordView> {
    const doc = ObjectId.isValid(id) ? await this.repo.findOwned(userId, new ObjectId(id)) : null;
    if (!doc) throw notFound();
    return this.toView(doc, await this.decrypt(doc));
  }

  async searchByMrn(userId: string, mrn: string): Promise<RecordView[]> {
    const index = await blindIndex(await this.kms.blindKey(userId), mrn);
    const docs = await this.repo.findByMrnIndex(userId, index);
    return Promise.all(docs.map(async (doc) => this.toView(doc, await this.decrypt(doc))));
  }

  async decrypt(doc: RecordDocument): Promise<SensitiveFields> {
    const fieldKey = await deriveFieldKey(await this.keys.getVersion(doc.ownerId, doc.keyVersion));
    const fields = {} as SensitiveFields;
    for (const field of SENSITIVE_FIELDS) {
      fields[field] = await decryptField(fieldKey, doc[field], fieldContext(doc, field));
    }
    return fields;
  }

  private toView(doc: RecordDocument, fields: SensitiveFields): RecordView {
    return {
      id: doc._id.toHexString(),
      keyVersion: doc.keyVersion,
      createdAt: doc.createdAt.toISOString(),
      ...fields,
    };
  }
}
