import Fastify, { type FastifyServerOptions } from 'fastify';
import type { Container } from './container.ts';
import { registerErrorHandler } from './http/errors.ts';
import { systemRoutes } from './routes/system.routes.ts';

export async function buildApp(container: Container, options: FastifyServerOptions = {}) {
  const app = Fastify({ bodyLimit: 256 * 1024, ...options });
  registerErrorHandler(app);
  await app.register(systemRoutes, container);
  return app;
}
