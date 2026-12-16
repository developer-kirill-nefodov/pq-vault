import Fastify, { type FastifyServerOptions } from 'fastify';
import type { Container } from './container.ts';
import { registerErrorHandler } from './http/errors.ts';
import { authRoutes } from './routes/auth.routes.ts';
import { recordsRoutes } from './routes/records.routes.ts';
import { systemRoutes } from './routes/system.routes.ts';

export async function buildApp(container: Container, options: FastifyServerOptions = {}) {
  const app = Fastify({ bodyLimit: 256 * 1024, ...options });
  app.decorateRequest('principal', null);
  registerErrorHandler(app);
  await app.register(systemRoutes, container);
  await app.register(authRoutes, container);
  await app.register(recordsRoutes, container);
  return app;
}
