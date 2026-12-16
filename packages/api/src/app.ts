import Fastify, { type FastifyInstance } from 'fastify';
import type { Container } from './container.ts';
import { registerErrorHandler } from './http/errors.ts';
import { adminRoutes } from './routes/admin.routes.ts';
import { authRoutes } from './routes/auth.routes.ts';
import { recordsRoutes } from './routes/records.routes.ts';
import { systemRoutes } from './routes/system.routes.ts';
import { httpsOptions } from './tls/tls.ts';

export interface AppOptions {
  logger?: boolean | { level: string };
}

export async function buildApp(
  container: Container,
  options: AppOptions = {},
): Promise<FastifyInstance> {
  const shared = { bodyLimit: 256 * 1024, logger: options.logger ?? false };
  const tls = container.config.tls;
  // HTTPS instances have a distinct generic type; routes only rely on the shared request API.
  const app = tls
    ? (Fastify({ ...shared, https: httpsOptions(tls) }) as unknown as FastifyInstance)
    : Fastify(shared);

  app.decorateRequest('principal', null);
  registerErrorHandler(app);
  await app.register(systemRoutes, container);
  await app.register(authRoutes, container);
  await app.register(recordsRoutes, container);
  await app.register(adminRoutes, container);
  return app;
}
