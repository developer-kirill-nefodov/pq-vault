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
  const runId = toBase64Url(randomBytes(6)).replace(/[-_]/g, 'x');
  url.pathname = `/pq-vault-test-${runId}`;
  const config = loadConfig({
    MONGO_URL: url.toString(),
    REDIS_URL: process.env.REDIS_URL ?? 'redis://localhost:6379',
    MASTER_KEY: toBase64Url(randomBytes(32)),
    ...env,
  });
  const container = await createContainer(config, {
    redisPrefix: `pqv-test-${runId}:`,
    ...overrides,
  });
  const app = await buildApp(container, { logger: false });
  await app.ready();
  return {
    container,
    app,
    async close() {
      await app.close();
      await container.db.dropDatabase();
      const keys = await container.redis.keys(`pqv-test-${runId}:*`);
      if (keys.length > 0) await container.redis.del(...keys);
      await container.close();
    },
  };
}

export async function registerUser(ctx: TestContext, email: string) {
  const res = await ctx.app.inject({
    method: 'POST',
    url: '/auth/register',
    payload: { email, password: 'correct horse battery staple' },
  });
  const body = res.json();
  return { userId: body.user.id as string, accessToken: body.accessToken as string };
}
