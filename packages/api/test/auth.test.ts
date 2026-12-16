import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { AccessTokenService } from '../src/http/auth.ts';
import { REFRESH_COOKIE } from '../src/routes/auth.routes.ts';
import { createTestContext, type TestContext } from './helpers.ts';

const stubTokens: AccessTokenService = {
  issue: async ({ userId, role }) => `${role}:${userId}`,
  verify: async () => {
    throw new Error('unused');
  },
};

let ctx: TestContext;

beforeAll(async () => {
  ctx = await createTestContext(
    { ADMIN_EMAILS: 'admin@example.com' },
    { accessTokens: stubTokens },
  );
});

afterAll(async () => {
  await ctx.close();
});

const password = 'correct horse battery staple';

function refreshCookie(res: { cookies: { name: string; value: string }[] }): string {
  const cookie = res.cookies.find((c) => c.name === REFRESH_COOKIE);
  if (!cookie) throw new Error('No refresh cookie');
  return cookie.value;
}

function refresh(token: string) {
  return ctx.app.inject({
    method: 'POST',
    url: '/auth/refresh',
    cookies: { [REFRESH_COOKIE]: token },
  });
}

async function register(email: string) {
  return ctx.app.inject({ method: 'POST', url: '/auth/register', payload: { email, password } });
}

describe('auth and sessions', () => {
  it('registers with an Argon2id hash and a hardened refresh cookie', async () => {
    const res = await register('Alice@Example.com');
    expect(res.statusCode).toBe(201);
    expect(res.json()).toMatchObject({
      user: { email: 'alice@example.com', role: 'user' },
      expiresIn: 300,
    });

    const cookie = res.cookies.find((c) => c.name === REFRESH_COOKIE);
    expect(cookie).toMatchObject({
      httpOnly: true,
      secure: true,
      sameSite: 'Strict',
      path: '/auth',
    });
    expect(Buffer.from(cookie?.value ?? '', 'base64url')).toHaveLength(32);

    const user = await ctx.container.db.collection('users').findOne({ email: 'alice@example.com' });
    expect(user?.passwordHash).toMatch(/^\$argon2id\$v=19\$m=19456,t=2,p=1\$/);
    expect((await register('alice@example.com')).statusCode).toBe(409);
  });

  it('assigns the admin role from ADMIN_EMAILS', async () => {
    expect((await register('admin@example.com')).json().user.role).toBe('admin');
  });

  it('logs in and rejects wrong passwords and unknown emails alike', async () => {
    await register('bob@example.com');
    const ok = await ctx.app.inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email: 'bob@example.com', password },
    });
    expect(ok.statusCode).toBe(200);

    for (const payload of [
      { email: 'bob@example.com', password: 'wrong password here' },
      { email: 'nobody@example.com', password },
    ]) {
      const res = await ctx.app.inject({ method: 'POST', url: '/auth/login', payload });
      expect(res.statusCode).toBe(401);
      expect(res.json()).toEqual({ error: 'invalid_credentials' });
    }
  });

  it('stores only the token hash in Redis', async () => {
    const token = refreshCookie(await register('hash@example.com'));
    const keys = await ctx.container.redis.keys('*');
    expect(keys.some((key) => key.includes(token))).toBe(false);
  });

  it('rotates the refresh token on every refresh', async () => {
    const first = refreshCookie(await register('carol@example.com'));
    const res = await refresh(first);
    expect(res.statusCode).toBe(200);
    const second = refreshCookie(res);
    expect(second).not.toBe(first);
    expect((await refresh(second)).statusCode).toBe(200);
  });

  it('lets exactly one of 3 parallel refreshes with the same token succeed', async () => {
    const token = refreshCookie(await register('dave@example.com'));
    const results = await Promise.all([refresh(token), refresh(token), refresh(token)]);
    expect(results.map((r) => r.statusCode).sort()).toEqual([200, 401, 401]);
  });

  it('revokes the whole family when an old token is reused', async () => {
    const first = refreshCookie(await register('erin@example.com'));
    const second = refreshCookie(await refresh(first));
    const third = refreshCookie(await refresh(second));

    expect((await refresh(first)).statusCode).toBe(401);
    expect((await refresh(third)).statusCode).toBe(401);
  });

  it('logs out by revoking the family and clearing the cookie', async () => {
    const token = refreshCookie(await register('frank@example.com'));
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/auth/logout',
      cookies: { [REFRESH_COOKIE]: token },
    });
    expect(res.statusCode).toBe(204);
    expect(res.cookies.find((c) => c.name === REFRESH_COOKIE)?.value).toBe('');
    expect((await refresh(token)).statusCode).toBe(401);
  });

  it('validates credentials', async () => {
    const res = await ctx.app.inject({
      method: 'POST',
      url: '/auth/register',
      payload: { email: 'x', password: 'short' },
    });
    expect(res.statusCode).toBe(400);
  });
});
