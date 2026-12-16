import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { Container } from '../container.ts';
import { authGuard, principalOf } from '../http/auth.ts';
import { sealedBoxSchema } from './schemas.ts';

const createBody = z.strictObject({ envelope: sealedBoxSchema });
const idParams = z.object({ id: z.string().regex(/^[a-f0-9]{24}$/) });
const searchQuery = z.object({ mrn: z.string().trim().min(1).max(64) });

export async function recordsRoutes(app: FastifyInstance, { records, accessTokens }: Container) {
  app.addHook('preHandler', authGuard(accessTokens));
  app.addHook('onSend', async (_request, reply) => {
    reply.header('Cache-Control', 'no-store');
  });

  app.post('/records', async (request, reply) => {
    const { envelope } = createBody.parse(request.body);
    return reply.code(201).send(await records.create(principalOf(request).userId, envelope));
  });

  app.get('/records/:id', async (request) => {
    const { id } = idParams.parse(request.params);
    return records.get(principalOf(request).userId, id);
  });

  app.get('/records', async (request) => {
    const { mrn } = searchQuery.parse(request.query);
    return { items: await records.searchByMrn(principalOf(request).userId, mrn) };
  });
}
