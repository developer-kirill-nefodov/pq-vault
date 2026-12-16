import { ObjectId, type Collection, type Db } from 'mongodb';
import type { Role } from '../http/auth.ts';

export interface UserDocument {
  _id: ObjectId;
  email: string;
  passwordHash: string;
  role: Role;
  createdAt: Date;
}

export class UsersRepo {
  private readonly users: Collection<UserDocument>;

  constructor(db: Db) {
    this.users = db.collection<UserDocument>('users');
  }

  async ensureIndexes(): Promise<void> {
    await this.users.createIndex({ email: 1 }, { unique: true });
  }

  async insert(doc: UserDocument): Promise<void> {
    await this.users.insertOne(doc);
  }

  findByEmail(email: string): Promise<UserDocument | null> {
    return this.users.findOne({ email });
  }

  findById(id: string): Promise<UserDocument | null> {
    return ObjectId.isValid(id)
      ? this.users.findOne({ _id: new ObjectId(id) })
      : Promise.resolve(null);
  }
}
