import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { Container } from '../container.ts';
import { authGuard } from '../http/auth.ts';
import { notFound } from '../http/errors.ts';

const rotateBody = z.strictObject({ userId: z.string().regex(/^[a-f0-9]{24}$/) });
const jobParams = z.object({ jobId: z.string().min(1).max(64) });

export async function adminRoutes(
  app: FastifyInstance,
  { accessTokens, keys, rotation }: Container,
) {
  app.addHook('preHandler', authGuard(accessTokens, 'admin'));

  /** Creates a new DEK version (new writes use it at once) and enqueues re-encryption of existing records. */
  app.post('/admin/rotate', async (request, reply) => {
    const { userId } = rotateBody.parse(request.body);
    const { fromVersion, toVersion } = await keys.rotate(userId);
    const jobId = await rotation.enqueue({ userId, toVersion });
    return reply.code(202).send({ jobId, fromVersion, toVersion });
  });

  app.get('/admin/rotate/:jobId', async (request) => {
    const { jobId } = jobParams.parse(request.params);
    const status = await rotation.status(jobId);
    if (!status) throw notFound();
    return status;
  });
}
