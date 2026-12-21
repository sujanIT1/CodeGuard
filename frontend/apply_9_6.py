"""Run once from the repo root:  python apply_9_6.py   (then delete this file).
Does Step 9.5 fixes + Step 9.6 (login page) + Step 9.7 (app shell)."""
from pathlib import Path

SRC = Path("frontend/src")
if not SRC.exists():
    raise SystemExit("Run this from the CodeGuard repo root (the folder that contains frontend/).")

def write(rel, text):
    p = SRC / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text.lstrip("\n"), encoding="utf-8")
    print("wrote", p)

# ---------------------------------------------------------------- auth/api.ts
write("auth/api.ts", r'''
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
''')

# ---------------------------------------------------------------- 9.6 login page
write("auth/LoginPage.tsx", r'''
import { useEffect, useState } from "react";
import { useAuth } from "./AuthContext";
import { ApiError, clearNotice, peekNotice } from "./api";

export default function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [wait, setWait] = useState(0); // lockout countdown in seconds
  const [notice] = useState(() => peekNotice() ?? "");

  useEffect(() => { document.title = "Log in · CodeGuard"; clearNotice(); }, []);

  // count the lockout down one second at a time
  useEffect(() => {
    if (wait <= 0) return;
    const t = setTimeout(() => setWait((w) => w - 1), 1000);
    return () => clearTimeout(t);
  }, [wait]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    if (busy || wait > 0) return;
    setBusy(true);
    setError("");
    try {
      await login(username.trim(), password);
    } catch (err) {
      if (err instanceof ApiError && err.status === 429) {
        setWait(err.retryAfter ?? 60);
        setError("");
      } else {
        setError((err as Error).message);
        setPassword("");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login page">
      <div className="grid login-grid">
        <section className="login-hero c-1-7">
          <div className="label">CodeGuard / Secure code review</div>
          <h1>Find the flaw.<br /><em className="accent">Prove the fix.</em></h1>
          <p className="lead">
            Upload a Python project, see where it is vulnerable, review an AI-proposed fix as a diff,
            and let a test decide whether it worked.
          </p>
        </section>

        <section className="login-form c-9-4" aria-labelledby="login-title">
          <hr className="rule rule-strong" style={{ marginTop: 0 }} />
          <h2 id="login-title">Log in</h2>

          {notice && <p className="login-note" role="status">{notice}</p>}

          <form onSubmit={submit} noValidate>
            <label className="label" htmlFor="username">Username</label>
            <input id="username" className="field" autoComplete="username" autoFocus
                   value={username} onChange={(e) => setUsername(e.target.value)} />

            <label className="label" htmlFor="password" style={{ display: "block", marginTop: "var(--s4)" }}>Password</label>
            <input id="password" className="field" type="password" autoComplete="current-password"
                   value={password} onChange={(e) => setPassword(e.target.value)} />

            {wait > 0 && (
              <div className="login-lock" role="alert">
                <strong>Too many attempts.</strong>
                <span>Try again in <span className="mono-count">{wait}</span> {wait === 1 ? "second" : "seconds"}.</span>
              </div>
            )}
            {error && <p className="login-error" role="alert">{error}</p>}

            <button className="btn btn-primary login-submit" type="submit"
                    disabled={busy || wait > 0 || !username.trim() || !password}>
              {busy ? "Logging in…" : wait > 0 ? `Wait ${wait}s` : "Log in"}
            </button>
          </form>
          <p className="label" style={{ marginTop: "var(--s4)" }}>Accounts are created by an administrator.</p>
        </section>
      </div>
    </main>
  );
}
''')

# ---------------------------------------------------------------- 9.7 app shell
write("Shell.tsx", r'''
import { useEffect, useState, type ReactNode } from "react";
import { useAuth } from "./auth/AuthContext";
import AdminPage from "./admin/AdminPage";

function useHash() {
  const [hash, setHash] = useState(location.hash || "#/projects");
  useEffect(() => {
    const on = () => setHash(location.hash || "#/projects");
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return hash;
}

export default function Shell({ children }: { children: ReactNode }) {
  const { user, logout } = useAuth();
  const hash = useHash();
  const isAdmin = user?.role === "admin";
  const onAdmin = hash.startsWith("#/admin") && isAdmin; // non-admins always land on Projects

  useEffect(() => {
    document.title = (onAdmin ? "Admin" : "Projects") + " · CodeGuard";
  }, [onAdmin]);

  return (
    <>
      <a className="skip" href="#main">Skip to content</a>
      <header className="shell-bar">
        <div className="page shell-inner">
          <a className="wordmark" href="#/projects">CodeGuard</a>
          <nav aria-label="Main">
            <a href="#/projects" aria-current={!onAdmin ? "page" : undefined}>Projects</a>
            {isAdmin && <a href="#/admin" aria-current={onAdmin ? "page" : undefined}>Admin</a>}
          </nav>
          <div className="shell-user">
            <span>{user?.username}</span>
            <span className={"tag" + (isAdmin ? " tag-accent" : "")}>{user?.role}</span>
            <button className="btn" onClick={logout}>Log out</button>
          </div>
        </div>
      </header>
      <div id="main" tabIndex={-1}>{onAdmin ? <AdminPage /> : children}</div>
    </>
  );
}
''')

write("admin/AdminPage.tsx", r'''
export default function AdminPage() {
  return (
    <main className="page" style={{ paddingTop: "var(--s5)" }}>
      <div className="label">Administration</div>
      <h1 style={{ fontSize: "var(--fs-h2)", marginTop: "var(--s2)" }}>Users, activity, overview, system</h1>
      <p className="muted" style={{ marginTop: "var(--s3)" }}>These four sections arrive in Step 9.11.</p>
    </main>
  );
}
''')

# ---------------------------------------------------------------- styles
write("design/app.css", r'''
.c-1-7 { grid-column: 1 / span 7; }
.c-9-4 { grid-column: 9 / span 4; }
.mono-count { font-family: var(--mono); font-variant-numeric: tabular-nums; }

/* login */
.login-grid { min-height: 100vh; align-content: center; row-gap: var(--s5); padding: var(--s5) 0; }
.login-hero h1 { margin: var(--s3) 0 var(--s4); }
.login-form form { margin-top: var(--s4); }
.login-submit { width: 100%; margin-top: var(--s5); padding: 14px 18px; }
.login-error { color: var(--accent); margin: var(--s3) 0 0; font-size: var(--fs-small); }
.login-lock { margin-top: var(--s4); padding: var(--s2) 0 var(--s2) var(--s3); border-left: 2px solid var(--accent);
  display: flex; flex-direction: column; gap: 2px; font-size: var(--fs-small); }
.login-note { border-left: 2px solid var(--ink); padding-left: var(--s3); font-size: var(--fs-small); margin: var(--s3) 0 0; }

/* shell */
.skip { position: absolute; left: -9999px; top: 0; background: var(--ink); color: var(--paper); padding: 8px 12px; z-index: 10; }
.skip:focus { left: 8px; top: 8px; }
.shell-bar { border-bottom: 2px solid var(--ink); background: var(--paper); position: sticky; top: 0; z-index: 5; }
.shell-inner { display: flex; align-items: center; gap: var(--s5); height: 60px; }
.wordmark { font: 400 1.4rem var(--serif); text-decoration: none; letter-spacing: -0.01em; }
.shell-bar nav { display: flex; gap: var(--s4); flex: 1; }
.shell-bar nav a { font: 500 var(--fs-small) var(--sans); text-decoration: none; padding: 4px 0; border-bottom: 2px solid transparent; }
.shell-bar nav a:hover { border-bottom-color: var(--rule); color: var(--ink); }
.shell-bar nav a[aria-current="page"] { border-bottom-color: var(--accent); }
.shell-user { display: flex; align-items: center; gap: var(--s3); font-size: var(--fs-small); }
.shell-user .btn { padding: 6px 12px; }
#main:focus { outline: none; }

@media (max-width: 800px) {
  .login-grid { min-height: auto; }
  .shell-inner { gap: var(--s3); height: auto; flex-wrap: wrap; padding-top: var(--s2); padding-bottom: var(--s2); }
  .shell-bar nav { order: 3; flex-basis: 100%; }
  .shell-user { margin-left: auto; }
}
''')

write("main.tsx", r'''
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './design/fonts'
import './design/tokens.css'
import './design/base.css'
import './design/app.css'
import App from './App.tsx'
import DesignSystem from './design/DesignSystem.tsx'
import Shell from './Shell.tsx'
import { AuthProvider } from './auth/AuthContext.tsx'
import RequireLogin from './auth/RequireLogin.tsx'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    {location.search.includes('design') ? (
      <DesignSystem />
    ) : (
      <AuthProvider>
        <RequireLogin>
          <Shell>
            <App />
          </Shell>
        </RequireLogin>
      </AuthProvider>
    )}
  </StrictMode>,
)
''')

# ---------------------------------------------------------------- 9.5 fix: send the token from the old screens
def patch(rel, edit):
    p = SRC / rel
    s = p.read_text(encoding="utf-8")
    if "authFetch" in s:
        print("already patched:", p); return
    p.write_text(edit(s), encoding="utf-8"); print("patched", p)

def app_edit(s):
    s = s.replace("fetch(`", "authFetch(`")
    s = s.replace("authFetch(`${API}/health`)", "fetch(`${API}/health`)")  # public route
    s = s.replace('const API = "http://127.0.0.1:8000";', 'import { API, authFetch } from "./auth/api";')
    return s

patch("App.tsx", app_edit)
patch("Dashboard.tsx", lambda s: 'import { authFetch } from "./auth/api";\n' + s.replace("fetch(`", "authFetch(`"))
patch("ChangePanel.tsx", lambda s: 'import { authFetch } from "./auth/api";\n' + s.replace("fetch(`", "authFetch(`"))

idx = Path("frontend/index.html")
h = idx.read_text(encoding="utf-8").replace("<title>frontend</title>", "<title>CodeGuard</title>")
idx.write_text(h, encoding="utf-8")
print("\nDone. Now run:  cd frontend && npm run build")