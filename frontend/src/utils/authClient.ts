/**
 * Global OpenWare Authentication Client & Fetch Interceptor
 *
 * Manages persisted JWT Bearer tokens and API keys in localStorage,
 * automatically injects credentials onto `/api/` requests, and emits
 * `openware:auth-required` / `openware:auth-updated` custom window events.
 */

export const STORAGE_KEYS = {
  AUTH_TOKEN: 'openware_auth_token',
  API_KEY: 'openware_api_key',
  AUTH_ROLE: 'openware_auth_role',
  AUTH_USER: 'openware_auth_user',
  AUTH_SESSION: 'openware_auth_session',
} as const;

export interface AuthState {
  isAuthenticated: boolean;
  role: string | null;
  userId: string | null;
  mode: 'cookie' | 'bearer' | 'api_key' | 'none';
  hasToken: boolean;
  hasApiKey: boolean;
}

type FetchFn = typeof window.fetch;

let rawNativeFetch: FetchFn | null = null;
let interceptorInstalled = false;

export function getStoredAuthToken(): string | null {
  try {
    return localStorage.getItem(STORAGE_KEYS.AUTH_TOKEN) || null;
  } catch {
    return null;
  }
}

export function getStoredApiKey(): string | null {
  try {
    return localStorage.getItem(STORAGE_KEYS.API_KEY) || null;
  } catch {
    return null;
  }
}

export function getAuthState(): AuthState {
  const token = getStoredAuthToken();
  const apiKey = getStoredApiKey();
  let role: string | null = null;
  let userId: string | null = null;
  let hasCookieSession = false;

  try {
    role = localStorage.getItem(STORAGE_KEYS.AUTH_ROLE);
    userId = localStorage.getItem(STORAGE_KEYS.AUTH_USER);
    hasCookieSession = localStorage.getItem(STORAGE_KEYS.AUTH_SESSION) === '1';
  } catch {
    // ignore storage errors
  }

  return {
    isAuthenticated: Boolean(hasCookieSession || token || apiKey),
    role,
    userId,
    mode: hasCookieSession ? 'cookie' : token ? 'bearer' : apiKey ? 'api_key' : 'none',
    hasToken: Boolean(token),
    hasApiKey: Boolean(apiKey),
  };
}

export function setAuthCredentials(params: {
  token?: string | null;
  apiKey?: string | null;
  role?: string | null;
  userId?: string | null;
  cookieSession?: boolean | null;
}): void {
  try {
    if (params.token) {
      localStorage.setItem(STORAGE_KEYS.AUTH_TOKEN, params.token);
    } else if (params.token === null) {
      localStorage.removeItem(STORAGE_KEYS.AUTH_TOKEN);
    }

    if (params.apiKey) {
      localStorage.setItem(STORAGE_KEYS.API_KEY, params.apiKey);
    } else if (params.apiKey === null) {
      localStorage.removeItem(STORAGE_KEYS.API_KEY);
    }

    if (params.cookieSession === true) {
      localStorage.setItem(STORAGE_KEYS.AUTH_SESSION, '1');
    } else if (params.cookieSession === false) {
      localStorage.removeItem(STORAGE_KEYS.AUTH_SESSION);
    }

    if (params.role) {
      localStorage.setItem(STORAGE_KEYS.AUTH_ROLE, params.role);
    } else if (params.role === null) {
      localStorage.removeItem(STORAGE_KEYS.AUTH_ROLE);
    }

    if (params.userId) {
      localStorage.setItem(STORAGE_KEYS.AUTH_USER, params.userId);
    } else if (params.userId === null) {
      localStorage.removeItem(STORAGE_KEYS.AUTH_USER);
    }
  } catch {
    // ignore storage errors
  }

  window.dispatchEvent(new CustomEvent('openware:auth-updated', { detail: getAuthState() }));
}

export function clearAuthCredentials(): void {
  try {
    localStorage.removeItem(STORAGE_KEYS.AUTH_TOKEN);
    localStorage.removeItem(STORAGE_KEYS.API_KEY);
    localStorage.removeItem(STORAGE_KEYS.AUTH_ROLE);
    localStorage.removeItem(STORAGE_KEYS.AUTH_USER);
    localStorage.removeItem(STORAGE_KEYS.AUTH_SESSION);
  } catch {
    // ignore storage errors
  }

  window.dispatchEvent(new CustomEvent('openware:auth-updated', { detail: getAuthState() }));
}

export function openAuthUnlockModal(reason?: string): void {
  window.dispatchEvent(
    new CustomEvent('openware:auth-required', {
      detail: { reason: reason || 'Authentication required' },
    })
  );
}

export async function exchangeApiKeyForToken(
  apiKey: string,
  userId?: string
): Promise<{
  ok: boolean;
  access_token?: string;
  role?: string;
  user_id?: string;
  error?: string;
}> {
  const fetchImpl = rawNativeFetch || window.fetch.bind(window);
  try {
    const res = await fetchImpl('/api/v1/system/token', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        api_key: apiKey.trim(),
        user_id: userId?.trim() || undefined,
      }),
    });

    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      return {
        ok: false,
        error: data?.detail || `Authentication failed (HTTP ${res.status})`,
      };
    }

    // Cookie-first UX: never store raw API key or bearer secret in localStorage.
    // The backend sets HttpOnly cookie `openware_access_token` scoped to `/api/v1`.
    setAuthCredentials({
      token: null,
      apiKey: null,
      cookieSession: true,
      role: data.role || 'analyst',
      userId: data.user_id || userId || 'soc_user',
    });

    return {
      ok: true,
      access_token: data.access_token,
      role: data.role,
      user_id: data.user_id,
    };
  } catch (err: any) {
    return {
      ok: false,
      error: err?.message || 'Network error contacting authentication service',
    };
  }
}

export async function syncAuthSessionFromServer(): Promise<AuthState> {
  const fetchImpl = rawNativeFetch || window.fetch.bind(window);
  try {
    const res = await fetchImpl('/api/v1/system/auth/me', {
      method: 'GET',
      credentials: 'same-origin',
    });
    if (!res.ok) return getAuthState();
    const data = await res.json().catch(() => null);
    if (!data) return getAuthState();

    if (data.authenticated) {
      setAuthCredentials({
        cookieSession: true,
        apiKey: null,
        role: data.role || 'analyst',
        userId: data.user_id || 'soc_user',
      });
    } else {
      clearAuthCredentials();
    }
  } catch {
    // keep current local metadata on transient network failure
  }
  return getAuthState();
}

export async function logoutAuthSession(): Promise<AuthState> {
  const fetchImpl = rawNativeFetch || window.fetch.bind(window);
  try {
    await fetchImpl('/api/v1/system/logout', {
      method: 'POST',
      credentials: 'same-origin',
    });
  } catch {
    // proceed clearing client state even if offline
  }
  clearAuthCredentials();
  return getAuthState();
}

function resolveRequestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url || '';
}

function isApiRequest(url: string): boolean {
  if (!url) return false;
  if (url.startsWith('/api/')) return true;
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.origin === window.location.origin && parsed.pathname.startsWith('/api/');
  } catch {
    return false;
  }
}

export function installGlobalAuthFetchInterceptor(): void {
  if (interceptorInstalled || typeof window === 'undefined') return;
  if ((window as any).__openwareFetchWrapped) {
    interceptorInstalled = true;
    return;
  }

  rawNativeFetch = window.fetch.bind(window);
  interceptorInstalled = true;
  (window as any).__openwareFetchWrapped = true;

  window.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = resolveRequestUrl(input);

    if (!isApiRequest(url)) {
      return rawNativeFetch!(input, init);
    }

    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined)
    );

    const skipAuthPrompt = headers.get('X-OpenWare-Skip-Auth-Prompt') === '1';
    if (skipAuthPrompt) {
      headers.delete('X-OpenWare-Skip-Auth-Prompt');
    }

    // Only inject credentials if the caller has not provided explicit auth headers
    if (!headers.has('Authorization') && !headers.has('X-API-Key')) {
      const token = getStoredAuthToken();
      const apiKey = getStoredApiKey();
      if (token) {
        headers.set('Authorization', `Bearer ${token}`);
      } else if (apiKey) {
        headers.set('X-API-Key', apiKey);
      }
    }

    const nextInit: RequestInit = {
      ...init,
      credentials: init?.credentials ?? 'same-origin',
      headers,
    };

    const res = await rawNativeFetch!(input, nextInit);

    // Emit auth-required event when protected API calls reject with 401
    if (
      res.status === 401 &&
      !url.includes('/api/v1/system/token') &&
      !url.includes('/api/v1/system/auth/me') &&
      !skipAuthPrompt
    ) {
      // Clear stale session metadata so re-auth prompts cleanly
      clearAuthCredentials();
      window.dispatchEvent(
        new CustomEvent('openware:auth-required', {
          detail: { url, status: 401 },
        })
      );
    }

    return res;
  };
}

/**
 * Return an EventSource URL with a short-lived `?token=<jwt>` when a JWT bearer
 * token is stored (cookies may be absent on API-key/headless or cross-port sessions).
 * Never appends raw API keys (`?api_key=`) to query strings.
 */
export function getAuthenticatedSseUrl(baseUrl: string): string {
  const token = getStoredAuthToken();
  if (!token) return baseUrl;
  const sep = baseUrl.includes('?') ? '&' : '?';
  return `${baseUrl}${sep}token=${encodeURIComponent(token)}`;
}

/**
 * Resolve the authenticated WebSocket URL (`/api/v1/sessions/{id}/vnc`) on the
 * current origin (`wss:` under HTTPS, `ws:` under HTTP), attaching `?token=<jwt>`
 * when a JWT bearer token is stored and relying on `HttpOnly` cookie otherwise.
 */
export function getAuthenticatedVncUrl(sessionId: string, vncPath?: string): string {
  if (typeof window === 'undefined' || !sessionId || sessionId === 'standby') {
    return '';
  }
  const cleanPath =
    vncPath && vncPath.startsWith('/')
      ? vncPath
      : `/api/v1/sessions/${encodeURIComponent(sessionId)}/vnc`;
  const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return getAuthenticatedSseUrl(`${wsProto}//${window.location.host}${cleanPath}`);
}

/**
 * Fetch a protected `/api/v1/...` download endpoint with Authorization/X-API-Key
 * headers and trigger a client-side Blob download without exposing credentials in URLs.
 */
export async function downloadAuthenticatedUrl(
  url: string,
  fallbackFilename?: string,
  openInline = false
): Promise<void> {
  if (url.startsWith('blob:') || url.startsWith('data:')) {
    const link = document.createElement('a');
    link.href = url;
    if (fallbackFilename) link.download = fallbackFilename;
    link.target = '_blank';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    return;
  }

  const resp = await fetch(url);
  if (!resp.ok) {
    throw new Error(`Authenticated download failed (${resp.status} ${resp.statusText})`);
  }
  const blob = await resp.blob();
  const blobUrl = URL.createObjectURL(blob);

  let resolvedName = fallbackFilename;
  if (!resolvedName) {
    const disp = resp.headers.get('content-disposition') || '';
    const match = disp.match(/filename="?([^";]+)"?/i);
    if (match?.[1]) resolvedName = match[1];
  }

  if (openInline) {
    window.open(blobUrl, '_blank');
  } else {
    const link = document.createElement('a');
    link.href = blobUrl;
    link.download = resolvedName || 'openware_export';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  }
  setTimeout(() => URL.revokeObjectURL(blobUrl), 60_000);
}
