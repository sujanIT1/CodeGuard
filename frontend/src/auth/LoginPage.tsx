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
