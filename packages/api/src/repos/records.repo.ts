import type { Collection, Db, ObjectId } from 'mongodb';

export const SENSITIVE_FIELDS = ['diagnosis', 'labResults', 'mrn'] as const;
export type SensitiveField = (typeof SENSITIVE_FIELDS)[number];

export interface RecordDocument extends Record<SensitiveField, string> {
  _id: ObjectId;
  ownerId: string;
  keyVersion: number;
  mrnIndex: string;
  createdAt: Date;
  updatedAt: Date;
}

export class RecordsRepo {
  private readonly records: Collection<RecordDocument>;

  constructor(db: Db) {
    this.records = db.collection<RecordDocument>('records');
  }

  async ensureIndexes(): Promise<void> {
    await this.records.createIndex({ ownerId: 1, mrnIndex: 1 });
    await this.records.createIndex({ ownerId: 1, keyVersion: 1 });
  }

  async insert(doc: RecordDocument): Promise<void> {
    await this.records.insertOne(doc);
  }

  findOwned(ownerId: string, id: ObjectId): Promise<RecordDocument | null> {
    return this.records.findOne({ _id: id, ownerId });
  }

  findByMrnIndex(ownerId: string, mrnIndex: string): Promise<RecordDocument[]> {
    return this.records.find({ ownerId, mrnIndex }).sort({ createdAt: -1 }).limit(100).toArray();
  }
}
