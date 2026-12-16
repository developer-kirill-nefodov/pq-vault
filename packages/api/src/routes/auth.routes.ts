import cookie from '@fastify/cookie';
import type { FastifyInstance, FastifyReply } from 'fastify';
import type { Container } from '../container.ts';
import { unauthorized } from '../http/errors.ts';
import { credentialsSchema, type SessionTokens } from '../services/auth.service.ts';
import { REFRESH_TTL_MS } from '../services/session.store.ts';

export const REFRESH_COOKIE = 'pqv_rt';
const COOKIE_OPTIONS = { httpOnly: true, secure: true, sameSite: 'strict', path: '/auth' } as const;

function sendSession(reply: FastifyReply, { refreshToken, ...session }: SessionTokens) {
  return reply
    .header('Cache-Control', 'no-store')
    .setCookie(REFRESH_COOKIE, refreshToken, { ...COOKIE_OPTIONS, maxAge: REFRESH_TTL_MS / 1000 })
    .send({ ...session, expiresIn: 300 });
}

export async function authRoutes(app: FastifyInstance, { auth }: Container) {
  await app.register(cookie);

  app.post('/auth/register', async (request, reply) => {
    return sendSession(reply.code(201), await auth.register(credentialsSchema.parse(request.body)));
  });

  app.post('/auth/login', async (request, reply) => {
    return sendSession(reply, await auth.login(credentialsSchema.parse(request.body)));
  });

  app.post('/auth/refresh', async (request, reply) => {
    const token = request.cookies[REFRESH_COOKIE];
    if (!token) throw unauthorized();
    return sendSession(reply, await auth.refresh(token));
  });

  app.post('/auth/logout', async (request, reply) => {
    const token = request.cookies[REFRESH_COOKIE];
    if (token) await auth.logout(token);
    return reply.clearCookie(REFRESH_COOKIE, COOKIE_OPTIONS).code(204).send();
  });
}
