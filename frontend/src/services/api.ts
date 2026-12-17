const API_BASE = '/api/v1';

const ACCESS_KEY = 'cs_access_token';
const REFRESH_KEY = 'cs_refresh_token';
const GUEST_KEY = 'cs_guest_session';

export function getGuestSessionId(): string {
  let id = localStorage.getItem(GUEST_KEY);
  if (!id) {
    id = 'guest-' + Math.random().toString(36).slice(2, 12);
    localStorage.setItem(GUEST_KEY, id);
  }
  return id;
}

export function getStoredTokens(): { access: string | null; refresh: string | null } {
  return {
    access: localStorage.getItem(ACCESS_KEY),
    refresh: localStorage.getItem(REFRESH_KEY),
  };
}

export function setStoredTokens(access: string, refresh: string): void {
  localStorage.setItem(ACCESS_KEY, access);
  localStorage.setItem(REFRESH_KEY, refresh);
}

export function clearStoredTokens(): void {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function tryRefreshToken(): Promise<string | null> {
  const { refresh } = getStoredTokens();
  if (!refresh) return null;
  try {
    const res = await fetch(`${API_BASE}/auth/refresh`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refresh_token: refresh }),
    });
    if (!res.ok) {
      clearStoredTokens();
      return null;
    }
    const data = await res.json();
    setStoredTokens(data.access_token, data.refresh_token);
    return data.access_token as string;
  } catch {
    return null;
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  retryOn401 = true,
): Promise<T> {
  const { access } = getStoredTokens();
  const headers = new Headers(options.headers || {});
  headers.set('X-Guest-Session', getGuestSessionId());
  if (access) {
    headers.set('Authorization', `Bearer ${access}`);
  }
  if (!(options.body instanceof FormData) && !headers.has('Content-Type') && options.body) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });

  if (res.status === 401 && retryOn401 && getStoredTokens().refresh) {
    const newAccess = await tryRefreshToken();
    if (newAccess) {
      return apiRequest<T>(path, options, false);
    }
  }

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errJson = await res.json();
      if (typeof errJson.detail === 'string') {
        detail = errJson.detail;
      } else if (Array.isArray(errJson.detail)) {
        detail = errJson.detail
          .map((item: { msg?: string; loc?: Array<string | number> }) => {
            const msg = (item.msg || 'Invalid input').replace(/^Value error,\s*/i, '');
            const field = item.loc && item.loc.length > 1 ? String(item.loc[item.loc.length - 1]) : '';
            return field ? `${field}: ${msg}` : msg;
          })
          .join(' • ');
      }
    } catch {
      // keep fallback detail
    }
    throw new ApiError(detail, res.status);
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return res.json() as Promise<T>;
}

export async function downloadPdfReport(scanRef: string): Promise<void> {
  const { access } = getStoredTokens();
  const headers = new Headers();
  headers.set('X-Guest-Session', getGuestSessionId());
  if (access) {
    headers.set('Authorization', `Bearer ${access}`);
  }
  const res = await fetch(`${API_BASE}/history/${encodeURIComponent(scanRef)}/report.pdf`, {
    headers,
  });
  if (!res.ok) {
    throw new ApiError(`Failed to generate PDF report (${res.status})`, res.status);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `CyberShield-Report-${scanRef}.pdf`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
