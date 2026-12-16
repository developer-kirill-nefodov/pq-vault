import { randomBytes } from '@pq-vault/crypto';
import { MongoServerError } from 'mongodb';
import type { KeysRepo } from '../repos/keys.repo.ts';
import type { KmsService } from './kms.service.ts';

export interface UserDek {
  version: number;
  dek: Uint8Array;
}

const DUPLICATE_KEY = 11000;

/** Envelope key management: one random DEK per user per version, stored only wrapped by the KMS. */
export class KeysService {
  private readonly repo: KeysRepo;
  private readonly kms: KmsService;

  constructor(repo: KeysRepo, kms: KmsService) {
    this.repo = repo;
    this.kms = kms;
  }

  async getActive(userId: string): Promise<UserDek> {
    const doc = await this.repo.findActive(userId);
    if (doc)
      return {
        version: doc.version,
        dek: await this.kms.unwrapDek(doc.wrapped, userId, doc.version),
      };
    return this.createVersion(userId, 1).catch(async (error: unknown) => {
      if (!(error instanceof MongoServerError && error.code === DUPLICATE_KEY)) throw error;
      return this.getActive(userId);
    });
  }

  async getVersion(userId: string, version: number): Promise<Uint8Array> {
    const doc = await this.repo.findVersion(userId, version);
    if (!doc) throw new Error(`Key version ${version} not found`);
    return this.kms.unwrapDek(doc.wrapped, userId, version);
  }

  /** Creates the next DEK version and marks older active versions as retiring. */
  async rotate(userId: string): Promise<{ fromVersion: number; toVersion: number }> {
    const latest = await this.repo.findLatest(userId);
    const fromVersion = latest?.version ?? 0;
    const { version } = await this.createVersion(userId, fromVersion + 1);
    await this.repo.retireOlder(userId, version);
    return { fromVersion, toVersion: version };
  }

  private async createVersion(userId: string, version: number): Promise<UserDek> {
    const dek = randomBytes(32);
    await this.repo.insert({
      userId,
      version,
      wrapped: await this.kms.wrapDek(dek, userId, version),
      status: 'active',
      createdAt: new Date(),
    });
    return { version, dek };
  }
}
