import type { Config } from './config.ts';
import { connectMongo } from './db/mongo.ts';
import { connectRedis, redisOptions } from './db/redis.ts';
import { RotationJobs } from './jobs/rotation.ts';
import { KeysRepo } from './repos/keys.repo.ts';
import { RecordsRepo } from './repos/records.repo.ts';
import { UsersRepo } from './repos/users.repo.ts';
import { AuthService } from './services/auth.service.ts';
import { KeysService } from './services/keys.service.ts';
import { KmsService } from './services/kms.service.ts';
import { PasswordService } from './services/password.service.ts';
import { RecordsService } from './services/records.service.ts';
import { SessionStore } from './services/session.store.ts';
import { HybridAccessTokenService } from './services/token.service.ts';

export interface ContainerOverrides {
  redisPrefix?: string;
  now?: () => number;
}

export type Container = Awaited<ReturnType<typeof createContainer>>;

export async function createContainer(config: Config, overrides: ContainerOverrides = {}) {
  const { client: mongo, db } = await connectMongo(config.mongoUrl);
  const kms = await KmsService.create(config.masterKey);
  const keysRepo = new KeysRepo(db);
  const recordsRepo = new RecordsRepo(db);
  const usersRepo = new UsersRepo(db);
  await Promise.all([
    keysRepo.ensureIndexes(),
    recordsRepo.ensureIndexes(),
    usersRepo.ensureIndexes(),
  ]);
  const redis = connectRedis(config.redisUrl);
  const keys = new KeysService(keysRepo, kms);
  const accessTokens = await HybridAccessTokenService.create(config.masterKey, overrides.now);
  const redisPrefix = overrides.redisPrefix ?? 'pqv:';
  const sessions = new SessionStore(redis, redisPrefix);
  const records = new RecordsService(recordsRepo, keys, kms);
  const rotation = new RotationJobs(redisOptions(config.redisUrl), redisPrefix, {
    keys,
    records,
    recordsRepo,
  });

  return {
    config,
    db,
    kms,
    keys,
    recordsRepo,
    records,
    rotation,
    redis,
    sessions,
    accessTokens,
    auth: new AuthService({
      users: usersRepo,
      passwords: await PasswordService.create(),
      sessions,
      accessTokens,
      adminEmails: config.adminEmails,
    }),
    async close() {
      await rotation.close();
      await Promise.all([mongo.close(), redis.quit()]);
    },
  };
}
