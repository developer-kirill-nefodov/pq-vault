import { DecryptionError } from '@pq-vault/crypto';
import type { FastifyError, FastifyInstance } from 'fastify';
import { ZodError } from 'zod';

export class HttpError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string) {
    super(code);
    this.name = 'HttpError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export const unauthorized = () => new HttpError(401, 'unauthorized');
export const forbidden = () => new HttpError(403, 'forbidden');
export const notFound = () => new HttpError(404, 'not_found');

export function registerErrorHandler(app: FastifyInstance): void {
  app.setErrorHandler((error: FastifyError | Error, request, reply) => {
    if (error instanceof HttpError) return reply.code(error.statusCode).send({ error: error.code });
    if (error instanceof ZodError) {
      return reply
        .code(400)
        .send({ error: 'invalid_request', issues: error.issues.map((i) => i.path.join('.')) });
    }
    if (error instanceof DecryptionError)
      return reply.code(400).send({ error: 'invalid_envelope' });
    if ('statusCode' in error && typeof error.statusCode === 'number' && error.statusCode < 500) {
      return reply.code(error.statusCode).send({ error: error.code ?? 'bad_request' });
    }
    request.log.error(error);
    return reply.code(500).send({ error: 'internal_error' });
  });
}
