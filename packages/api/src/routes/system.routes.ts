import type { FastifyInstance } from 'fastify';
import type { Container } from '../container.ts';

export async function systemRoutes(app: FastifyInstance, { kms }: Pick<Container, 'kms'>) {
  app.get('/health', async () => ({ status: 'ok' }));
  app.get('/kms/public-key', async () => kms.publicKey());
}
