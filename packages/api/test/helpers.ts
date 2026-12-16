import { randomBytes, toBase64Url } from '@pq-vault/crypto';
import { buildApp } from '../src/app.ts';
import { loadConfig } from '../src/config.ts';
import { createContainer, type Container, type ContainerOverrides } from '../src/container.ts';

export interface TestContext {
  container: Container;
  app: Awaited<ReturnType<typeof buildApp>>;
  close(): Promise<void>;
}

export async function createTestContext(
  env: Record<string, string> = {},
  overrides: ContainerOverrides = {},
): Promise<TestContext> {
  const mongoBase = process.env.MONGO_URL ?? 'mongodb://localhost:27017/pq-vault-test';
  const url = new URL(mongoBase);
  url.pathname = `/pq-vault-test-${toBase64Url(randomBytes(6)).replace(/[-_]/g, 'x')}`;
  const config = loadConfig({
    MONGO_URL: url.toString(),
    REDIS_URL: process.env.REDIS_URL ?? 'redis://localhost:6379',
    MASTER_KEY: toBase64Url(randomBytes(32)),
    ...env,
  });
  const container = await createContainer(config, overrides);
  const app = await buildApp(container, { logger: false });
  await app.ready();
  return {
    container,
    app,
    async close() {
      await app.close();
      await container.db.dropDatabase();
      await container.close();
    },
  };
}
