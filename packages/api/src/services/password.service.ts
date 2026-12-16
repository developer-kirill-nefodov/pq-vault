import argon2 from 'argon2';
import { randomBytes } from '@pq-vault/crypto';

const OPTIONS = { type: argon2.argon2id, memoryCost: 19_456, timeCost: 2, parallelism: 1 } as const;

/** Argon2id hashing. Unknown users are checked against a dummy hash to keep timing uniform. */
export class PasswordService {
  private readonly dummyHash: string;

  private constructor(dummyHash: string) {
    this.dummyHash = dummyHash;
  }

  static async create(): Promise<PasswordService> {
    return new PasswordService(await argon2.hash(Buffer.from(randomBytes(32)), OPTIONS));
  }

  hash(password: string): Promise<string> {
    return argon2.hash(password, OPTIONS);
  }

  async verify(hash: string | undefined, password: string): Promise<boolean> {
    const ok = await argon2.verify(hash ?? this.dummyHash, password).catch(() => false);
    return ok && hash !== undefined;
  }
}
