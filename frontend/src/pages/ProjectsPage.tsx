import { useEffect, useState } from "react";
import type { ChangeEvent, FormEvent } from "react";
import { API, authFetch } from "../auth/api";
import { useAuth } from "../auth/AuthContext";
import { projectHref } from "../router";

type Row = {
  id: number;
  name: string;
  owner: string | null;
  created_at: string;
  scan_count: number;
  last_scan_id: number | null;
  last_finding_count: number | null;
};

const when = (iso: string) =>
  new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });

export default function ProjectsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [rows, setRows] = useState<Row[] | null>(null);
  const [loadError, setLoadError] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    document.title = "Projects · CodeGuard";
    let alive = true;
    authFetch(`${API}/projects`)
      .then(async (r) => {
        const d = await r.json().catch(() => null);
        if (!r.ok) throw new Error((d && d.detail) || "Could not load your projects");
        if (alive) setRows(d);
      })
      .catch((e) => {
        if (alive) setLoadError(e instanceof Error ? e.message : "Could not load your projects");
      });
    return () => {
      alive = false;
    };
  }, []);

  async function upload(e: FormEvent) {
    e.preventDefault();
    if (!file || busy) return;
    setBusy(true);
    setError("");
    try {
      const form = new FormData();
      form.append("file", file);
      const r = await authFetch(`${API}/projects/upload`, { method: "POST", body: form });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.detail ?? "Upload failed");
      location.hash = `/projects/${d.project_id}`; // open the new project straight away
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="page">
      <header className="grid projects-head">
        <div className="c-1-8">
          <div className="label">{isAdmin ? "Every user's work" : "Your work"}</div>
          <h1>Projects</h1>
        </div>
        <p className="c-9-4 lead">Upload a Python project as a ZIP. CodeGuard reads it, finds the risks, and checks every fix before you accept it.</p>
      </header>

      <hr className="rule rule-strong" />

      <section className="grid" aria-labelledby="new-project">
        <div className="c-1-4"><div className="label" id="new-project">New project</div></div>
        <form className="c-5-8 upload" onSubmit={upload}>
          <input
            type="file"
            accept=".zip"
            aria-label="Choose a ZIP file"
            onChange={(e: ChangeEvent<HTMLInputElement>) => { setFile(e.target.files?.[0] ?? null); setError(""); }}
          />
          <button className="btn btn-primary" type="submit" disabled={!file || busy}>
            {busy ? "Uploading…" : "Upload"}
          </button>
          {error && <p className="login-error note" role="alert">{error}</p>}
          <p className="note">ZIP files only. Unsafe paths, links and oversized archives are refused.</p>
        </form>
      </section>

      <hr className="rule" />

      <section className="grid" aria-labelledby="library">
        <div className="c-1-4">
          <div className="label" id="library">Library</div>
          {rows && <p className="mono-count lead">{rows.length}</p>}
        </div>
        <div className="c-5-8">
          {loadError && <p className="login-error" role="alert">{loadError}</p>}
          {!rows && !loadError && <p className="muted">Loading…</p>}
          {rows && rows.length === 0 && (
            <p className="empty">Nothing here yet. Upload a ZIP above and your first project will appear in this list.</p>
          )}
          {rows && rows.length > 0 && (
            <ul className="proj-list">
              {rows.map((p) => (
                <li key={p.id}>
                  <a className="proj-row" href={projectHref(p.id)}>
                    <span className="proj-name">{p.name}</span>
                    <span className="proj-meta">
                      {p.scan_count === 0 ? "Not scanned" : `${p.scan_count} scan${p.scan_count === 1 ? "" : "s"}`}
                      {p.last_finding_count !== null && (
                        <>
                          {" · "}
                          <span className={p.last_finding_count > 0 ? "accent" : ""}>
                            {p.last_finding_count} finding{p.last_finding_count === 1 ? "" : "s"}
                          </span>
                        </>
                      )}
                    </span>
                    <span className="proj-sub">
                      Added {when(p.created_at)}
                      {isAdmin && <> · owner <b>{p.owner ?? "none (before accounts)"}</b></>}
                    </span>
                  </a>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
    </main>
  );
}