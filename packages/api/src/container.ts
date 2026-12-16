import type { Config } from './config.ts';
import { connectMongo } from './db/mongo.ts';
import type { AccessTokenVerifier } from './http/auth.ts';
import { unauthorized } from './http/errors.ts';
import { KeysRepo } from './repos/keys.repo.ts';
import { RecordsRepo } from './repos/records.repo.ts';
import { KeysService } from './services/keys.service.ts';
import { KmsService } from './services/kms.service.ts';
import { RecordsService } from './services/records.service.ts';

const rejectAll: AccessTokenVerifier = {
  verify: () => Promise.reject(unauthorized()),
};

export interface ContainerOverrides {
  accessTokens?: AccessTokenVerifier;
}

export type Container = Awaited<ReturnType<typeof createContainer>>;

export async function createContainer(config: Config, overrides: ContainerOverrides = {}) {
  const { client: mongo, db } = await connectMongo(config.mongoUrl);
  const kms = await KmsService.create(config.masterKey);
  const keysRepo = new KeysRepo(db);
  const recordsRepo = new RecordsRepo(db);
  await Promise.all([keysRepo.ensureIndexes(), recordsRepo.ensureIndexes()]);
  const keys = new KeysService(keysRepo, kms);

  return {
    config,
    db,
    kms,
    keys,
    recordsRepo,
    records: new RecordsService(recordsRepo, keys, kms),
    accessTokens: overrides.accessTokens ?? rejectAll,
    async close() {
      await mongo.close();
    },
  };
}
