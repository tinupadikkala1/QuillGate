import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { API_BASE } from '../api/client';

export interface AuthUser {
  id: string;
  institution: { id: string; slug: string; name: string };
  institution_status: string;
  email: string;
  display_name: string;
  role: 'platform_admin' | 'inst_admin' | 'officer' | 'staff' | 'auditor';
  officer_role: string | null;
  is_active: boolean;
  last_login_at: string | null;
  permissions: string[];
}

interface AuthContextValue {
  user: AuthUser | null;
  accessToken: string | null;
  loading: boolean;
  pwdChangeRequired: boolean;
  changePassword: (current: string, next: string) => Promise<void>;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  authFetch: <T>(path: string, init?: RequestInit) => Promise<T>;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [accessToken, setAccessToken] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [pwdChangeRequired, setPwdChangeRequired] = useState(false);
  const refreshPromise = useRef<Promise<string | null> | null>(null);

  const tryRefresh = useCallback(async (): Promise<string | null> => {
    if (refreshPromise.current) return refreshPromise.current;
    refreshPromise.current = (async () => {
      try {
        const res = await fetch(`${API_BASE}/auth/refresh`, {
          method: 'POST',
          credentials: 'include',
          headers: { 'X-Requested-With': 'pqdx' },
        });
        if (!res.ok) return null;
        const data = (await res.json()) as { access_token: string; pwd_change_required: boolean; user: AuthUser };
        setAccessToken(data.access_token);
        setUser(data.user);
        setPwdChangeRequired(data.pwd_change_required);
        return data.access_token;
      } catch {
        return null;
      } finally {
        refreshPromise.current = null;
      }
    })();
    return refreshPromise.current;
  }, []);

  useEffect(() => {
    void (async () => {
      await tryRefresh();
      setLoading(false);
    })();
  }, [tryRefresh]);

  const login = useCallback(async (email: string, password: string) => {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body?.error?.message ?? 'Invalid email or password.');
    }
    const data = (await res.json()) as { access_token: string; pwd_change_required: boolean; user: AuthUser };
    setAccessToken(data.access_token);
    setUser(data.user);
    setPwdChangeRequired(data.pwd_change_required);
  }, []);

  const logout = useCallback(async () => {
    if (accessToken) {
      await fetch(`${API_BASE}/auth/logout`, {
        method: 'POST',
        credentials: 'include',
        headers: { Authorization: `Bearer ${accessToken}`, 'X-Requested-With': 'pqdx' },
      }).catch(() => {});
    }
    setAccessToken(null);
    setUser(null);
  }, [accessToken]);

  const authFetch = useCallback(
    async <T,>(path: string, init?: RequestInit): Promise<T> => {
      const doReq = async (tok: string | null) =>
        fetch(`${API_BASE}${path}`, {
          ...init,
          credentials: 'include',
          headers: {
            'Content-Type': 'application/json',
            ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
            ...(init?.headers ?? {}),
          },
        });

      let res = await doReq(accessToken);
      if (res.status === 401 && accessToken) {
        const nextTok = await tryRefresh();
        if (nextTok) res = await doReq(nextTok);
      }
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        const msg = body?.error?.message ?? `Request failed (${res.status})`;
        const err = new Error(msg) as Error & { code?: string; details?: Record<string, unknown> };
        err.code = body?.error?.code;
        err.details = body?.error?.details;
        throw err;
      }
      if (res.status === 204) return undefined as T;
      return (await res.json()) as T;
    },
    [accessToken, tryRefresh],
  );

  const changePassword = useCallback(
    async (current: string, next: string) => {
      await authFetch<void>('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: current, new_password: next }),
      });
      setPwdChangeRequired(false);
    },
    [authFetch],
  );

  const hasPermission = useCallback(
    (perm: string) => Boolean(user?.permissions.includes(perm)),
    [user],
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        accessToken,
        loading,
        pwdChangeRequired,
        changePassword,
        login,
        logout,
        authFetch,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
