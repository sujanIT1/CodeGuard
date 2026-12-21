export const API = import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000";

const KEY = "codeguard_token";
export const LOGOUT_EVENT = "codeguard:logout";

export const getToken = () => sessionStorage.getItem(KEY);
export const setToken = (t: string) => sessionStorage.setItem(KEY, t);
export const clearToken = () => sessionStorage.removeItem(KEY);

/** Same as fetch(), but adds the login token and logs out on 401. Works with full URLs. */
export async function authFetch(url: string, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const res = await fetch(url, { ...init, headers });
  if (res.status === 401) {
    clearToken();
    window.dispatchEvent(new Event(LOGOUT_EVENT));
  }
  return res;
}

export type User = { id: number; username: string; role: string; is_active: boolean };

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
    throw new Error("Cannot reach the server. Is the backend running?");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail ?? "Login failed.");
  setToken(data.token);
  return data.user as User;
}