import type { Config } from './config.ts';
import { connectMongo } from './db/mongo.ts';
import { KeysRepo } from './repos/keys.repo.ts';
import { KeysService } from './services/keys.service.ts';
import { KmsService } from './services/kms.service.ts';

export type Container = Awaited<ReturnType<typeof createContainer>>;

export async function createContainer(config: Config) {
  const { client: mongo, db } = await connectMongo(config.mongoUrl);
  const kms = await KmsService.create(config.masterKey);
  const keysRepo = new KeysRepo(db);
  await keysRepo.ensureIndexes();

  return {
    config,
    db,
    kms,
    keys: new KeysService(keysRepo, kms),
    async close() {
      await mongo.close();
    },
  };
}
