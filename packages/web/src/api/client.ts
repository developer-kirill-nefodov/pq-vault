export interface SessionUser {
  id: string;
  email: string;
  role: 'user' | 'admin';
}

export interface SessionResponse {
  accessToken: string;
  expiresIn: number;
  user: SessionUser;
}

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, code: string) {
    super(code);
    this.name = 'ApiError';
    this.status = status;
  }
}

type TokenProvider = {
  getToken(): string | null;
  refresh(): Promise<string | null>;
};

let tokens: TokenProvider = { getToken: () => null, refresh: async () => null };

export function setTokenProvider(provider: TokenProvider): void {
  tokens = provider;
}

async function send(path: string, init: RequestInit, token: string | null): Promise<Response> {
  const headers = new Headers(init.headers);
  if (init.body) headers.set('Content-Type', 'application/json');
  if (token) headers.set('Authorization', `Bearer ${token}`);
  return fetch(path, { ...init, headers, credentials: 'same-origin' });
}

/** JSON request with the in-memory access token; retries once after a silent refresh on 401. */
export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res = await send(path, init, tokens.getToken());
  if (res.status === 401 && !path.startsWith('/auth/')) {
    const refreshed = await tokens.refresh();
    if (refreshed) res = await send(path, init, refreshed);
  }
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { error?: string };
    throw new ApiError(res.status, body.error ?? 'request_failed');
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export function postJson<T>(path: string, body?: unknown): Promise<T> {
  return api<T>(path, { method: 'POST', body: body === undefined ? null : JSON.stringify(body) });
}
