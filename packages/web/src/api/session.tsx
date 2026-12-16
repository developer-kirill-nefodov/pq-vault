import {
  createContext,
  use,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { postJson, setTokenProvider, type SessionResponse, type SessionUser } from './client.ts';

interface SessionState {
  user: SessionUser | null;
  ready: boolean;
  login(email: string, password: string): Promise<void>;
  register(email: string, password: string): Promise<void>;
  logout(): Promise<void>;
}

const SessionContext = createContext<SessionState | null>(null);

/** Keeps the access token in memory only; the refresh token lives in an httpOnly cookie. */
export function SessionProvider({ children }: { children: ReactNode }) {
  const token = useRef<string | null>(null);
  const pendingRefresh = useRef<Promise<string | null> | null>(null);
  const [user, setUser] = useState<SessionUser | null>(null);
  const [ready, setReady] = useState(false);

  const apply = useCallback((session: SessionResponse | null) => {
    token.current = session?.accessToken ?? null;
    setUser(session?.user ?? null);
  }, []);

  const refresh = useCallback(() => {
    pendingRefresh.current ??= postJson<SessionResponse>('/auth/refresh')
      .then((session) => {
        apply(session);
        return session.accessToken;
      })
      .catch(() => {
        apply(null);
        return null;
      })
      .finally(() => {
        pendingRefresh.current = null;
      });
    return pendingRefresh.current;
  }, [apply]);

  useEffect(() => {
    setTokenProvider({ getToken: () => token.current, refresh });
    void refresh().finally(() => setReady(true));
  }, [refresh]);

  const value = useMemo<SessionState>(
    () => ({
      user,
      ready,
      login: async (email, password) => apply(await postJson('/auth/login', { email, password })),
      register: async (email, password) =>
        apply(await postJson('/auth/register', { email, password })),
      logout: async () => {
        await postJson('/auth/logout').catch(() => undefined);
        apply(null);
      },
    }),
    [user, ready, apply],
  );

  return <SessionContext value={value}>{children}</SessionContext>;
}

export function useSession(): SessionState {
  const session = use(SessionContext);
  if (!session) throw new Error('useSession must be used inside SessionProvider');
  return session;
}
