import type { FastifyRequest } from 'fastify';
import { forbidden, unauthorized } from './errors.ts';

export type Role = 'user' | 'admin';

export interface Principal {
  userId: string;
  role: Role;
}

export interface AccessTokenService {
  issue(principal: Principal): Promise<string>;
  verify(token: string): Promise<Principal>;
}

declare module 'fastify' {
  interface FastifyRequest {
    principal: Principal | null;
  }
}

export function authGuard(verifier: AccessTokenService, role?: Role) {
  return async (request: FastifyRequest) => {
    const header = request.headers.authorization;
    if (!header?.startsWith('Bearer ')) throw unauthorized();
    request.principal = await verifier.verify(header.slice('Bearer '.length)).catch(() => {
      throw unauthorized();
    });
    if (role && request.principal.role !== role) throw forbidden();
  };
}

export function principalOf(request: FastifyRequest): Principal {
  if (!request.principal) throw unauthorized();
  return request.principal;
}
