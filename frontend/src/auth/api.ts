export const API = import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000";

const KEY = "codeguard_token";
const NOTICE_KEY = "codeguard_notice";
export const LOGOUT_EVENT = "codeguard:logout";

export const getToken = () => sessionStorage.getItem(KEY);
export const setToken = (t: string) => sessionStorage.setItem(KEY, t);
export const clearToken = () => sessionStorage.removeItem(KEY);
export const peekNotice = () => sessionStorage.getItem(NOTICE_KEY);
export const clearNotice = () => sessionStorage.removeItem(NOTICE_KEY);

/** Same as fetch(), but adds the login token and logs out on 401. Works with full URLs. */
export async function authFetch(url: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(url, { ...init, headers });
  if (res.status === 401) {
    if (token) sessionStorage.setItem(NOTICE_KEY, "Your session ended. Please log in again.");
    clearToken();
    window.dispatchEvent(new Event(LOGOUT_EVENT));
  }
  return res;
}

export type User = { id: number; username: string; role: string; is_active: boolean };

export class ApiError extends Error {
  status: number;
  retryAfter: number | null;
  constructor(message: string, status: number, retryAfter: number | null = null) {
    super(message);
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

/** Login uses plain fetch so a wrong password (401) is shown as an error, not treated as an expired session. */
export async function login(username: string, password: string): Promise<User> {
  let res: Response;
  try {
    res = await fetch(`${API}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
  } catch {
    throw new ApiError("Cannot reach the server. Is the backend running?", 0);
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const header = Number(res.headers.get("Retry-After"));
    const fromText = Number(/(\d+)\s*second/.exec(String(data.detail ?? ""))?.[1]);
    const wait = res.status === 429 ? header || fromText || 60 : null;
    throw new ApiError(data.detail ?? "Login failed.", res.status, wait);
  }
  setToken(data.token);
  clearNotice();
  return data.user as User;
}
