import type { SealedBox } from '@pq-vault/crypto';
import type { Collection, Db } from 'mongodb';

export type KeyStatus = 'active' | 'retiring';

export interface KeyDocument {
  userId: string;
  version: number;
  wrapped: SealedBox;
  status: KeyStatus;
  createdAt: Date;
}

export class KeysRepo {
  private readonly keys: Collection<KeyDocument>;

  constructor(db: Db) {
    this.keys = db.collection<KeyDocument>('keys');
  }

  async ensureIndexes(): Promise<void> {
    await this.keys.createIndex({ userId: 1, version: 1 }, { unique: true });
  }

  findActive(userId: string): Promise<KeyDocument | null> {
    return this.keys.findOne({ userId, status: 'active' }, { sort: { version: -1 } });
  }

  findVersion(userId: string, version: number): Promise<KeyDocument | null> {
    return this.keys.findOne({ userId, version });
  }

  findLatest(userId: string): Promise<KeyDocument | null> {
    return this.keys.findOne({ userId }, { sort: { version: -1 } });
  }

  async insert(doc: KeyDocument): Promise<void> {
    await this.keys.insertOne({ ...doc });
  }

  async retireOlder(userId: string, version: number): Promise<void> {
    await this.keys.updateMany(
      { userId, version: { $lt: version }, status: 'active' },
      { $set: { status: 'retiring' } },
    );
  }
}
