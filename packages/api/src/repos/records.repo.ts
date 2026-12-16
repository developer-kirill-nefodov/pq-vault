import type { AnyBulkWriteOperation, Collection, Db, ObjectId } from 'mongodb';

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

  findBelowVersion(ownerId: string, version: number, limit: number): Promise<RecordDocument[]> {
    return this.records
      .find({ ownerId, keyVersion: { $lt: version } })
      .sort({ _id: 1 })
      .limit(limit)
      .toArray();
  }

  countBelowVersion(ownerId: string, version: number): Promise<number> {
    return this.records.countDocuments({ ownerId, keyVersion: { $lt: version } });
  }

  /** Replaces encrypted fields only if the document still has the version it was read with. */
  async replaceEncrypted(
    updates: {
      id: ObjectId;
      fromVersion: number;
      toVersion: number;
      fields: Record<SensitiveField, string>;
    }[],
  ): Promise<number> {
    if (updates.length === 0) return 0;
    const operations: AnyBulkWriteOperation<RecordDocument>[] = updates.map((u) => ({
      updateOne: {
        filter: { _id: u.id, keyVersion: u.fromVersion },
        update: { $set: { ...u.fields, keyVersion: u.toVersion, updatedAt: new Date() } },
      },
    }));
    const result = await this.records.bulkWrite(operations, { ordered: false });
    return result.modifiedCount;
  }

  findByMrnIndex(ownerId: string, mrnIndex: string): Promise<RecordDocument[]> {
    return this.records.find({ ownerId, mrnIndex }).sort({ createdAt: -1 }).limit(100).toArray();
  }
}
