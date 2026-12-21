import { useState } from "react";
import { useAuth } from "./AuthContext";

export default function LoginPage() {
  const { login } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true); setError("");
    try { await login(username, password); }
    catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }

  return (
    <main className="page" style={{ maxWidth: 420, paddingTop: "var(--s6)" }}>
      <h1 style={{ fontSize: "var(--fs-h2)" }}>Log in</h1>
      <input className="field" placeholder="Username" aria-label="Username" value={username}
             onChange={(e) => setUsername(e.target.value)} />
      <input className="field" type="password" placeholder="Password" aria-label="Password" value={password}
             onChange={(e) => setPassword(e.target.value)}
             onKeyDown={(e) => e.key === "Enter" && submit()} style={{ marginTop: "var(--s3)" }} />
      {error && <p className="accent" role="alert" style={{ marginTop: "var(--s3)" }}>{error}</p>}
      <p style={{ marginTop: "var(--s4)" }}>
        <button className="btn btn-primary" onClick={submit} disabled={busy || !username || !password}>
          {busy ? "Logging in…" : "Log in"}
        </button>
      </p>
    </main>
  );
}