import { useEffect, useState } from "react";
import { API, authFetch } from "../auth/api";
import FindingsSection from "./FindingsSection";

type TreeNode = { name: string; path: string; type: "dir" | "file"; size?: number; children?: TreeNode[] };

type TreeResponse = {
  project_id: number;
  name: string;
  detection: {
    primary_language: string | null;
    is_python_project: boolean;
    python_files: string[];
    dependency_files: string[];
  };
  tree: TreeNode;
};

type ScanRow = {
  id: number;
  status: string;
  started_at: string;
  finished_at: string | null;
  finding_count: number;
  by_severity: Record<string, number>;
};

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

const size = (n: number) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);
const stamp = (iso: string) =>
  new Date(iso).toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });

function Tree({ node }: { node: TreeNode }) {
  if (!node.children?.length) return null;
  return (
    <ul className="tree">
      {node.children.map((c) => (
        <li key={c.path}>
          <div className={"tree-item " + c.type}>
            <span>{c.name}{c.type === "dir" ? "/" : ""}</span>
            {c.type === "file" && c.size !== undefined && <span className="tree-size">{size(c.size)}</span>}
          </div>
          <Tree node={c} />
        </li>
      ))}
    </ul>
  );
}

export default function ProjectPage({ projectId }: { projectId: number }) {
  const [project, setProject] = useState<TreeResponse | null>(null);
  const [scans, setScans] = useState<ScanRow[] | null>(null);
  const [scanId, setScanId] = useState<number | null>(null);
  const [loadError, setLoadError] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [warnings, setWarnings] = useState<string[]>([]);

  useEffect(() => {
    let alive = true;
    const get = async (path: string) => {
      const r = await authFetch(`${API}${path}`);
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.detail ?? "Could not load this project");
      return d;
    };
    Promise.all([get(`/projects/${projectId}/tree`), get(`/projects/${projectId}/scans`)])
      .then(([tree, list]) => {
        if (!alive) return;
        document.title = `${tree.name} · CodeGuard`;
        setProject(tree);
        setScans(list);
        setScanId(list[0]?.id ?? null); // open the newest scan straight away
      })
      .catch((e) => {
        if (alive) setLoadError(e instanceof Error ? e.message : "Could not load this project");
      });
    return () => {
      alive = false;
    };
  }, [projectId]);

  async function runScan() {
    setScanning(true);
    setError("");
    try {
      const r = await authFetch(`${API}/projects/${projectId}/scan`, { method: "POST" });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.detail ?? "The scan failed");
      const list = await authFetch(`${API}/projects/${projectId}/scans`);
      const rows = await list.json();
      if (!list.ok) throw new Error("Could not refresh the scan list");
      setScans(rows);
      setScanId(d.scan_id);
      setWarnings(d.warnings ?? []);
    } catch (e) {
      setError(e instanceof Error ? e.message : "The scan failed");
    } finally {
      setScanning(false);
    }
  }

  // The report needs the login token, which a plain link cannot send. So it is fetched here and shown from memory.
  async function report(download: boolean) {
    if (scanId === null) return;
    const win = download ? null : window.open("", "_blank"); // opened first so the browser allows it
    try {
      const r = await authFetch(`${API}/scans/${scanId}/report${download ? "?download=true" : ""}`);
      if (!r.ok) throw new Error("Could not load the report");
      const url = URL.createObjectURL(await r.blob());
      if (download) {
        const a = document.createElement("a");
        a.href = url;
        a.download = `codeguard-report-scan-${scanId}.html`;
        document.body.appendChild(a);
        a.click();
        a.remove();
      } else if (win) {
        win.location.href = url;
      }
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (e) {
      win?.close();
      setError(e instanceof Error ? e.message : "Could not load the report");
    }
  }

  if (loadError) {
    return (
      <main className="page" style={{ paddingTop: "var(--s5)" }}>
        <a href="#/projects">← All projects</a>
        <p className="login-error" role="alert" style={{ marginTop: "var(--s4)" }}>{loadError}</p>
      </main>
    );
  }
  if (!project || !scans) {
    return <main className="page" style={{ paddingTop: "var(--s5)" }}><p className="muted">Loading project…</p></main>;
  }

  const d = project.detection;
  const current = scans.find((s) => s.id === scanId) ?? null;

  return (
    <main className="page">
      <header className="project-head">
        <a href="#/projects" className="label back">← All projects</a>
        <h1>{project.name}</h1>
        <p className="facts">
          {d.primary_language ?? "no language detected"} · {d.python_files.length} Python file{d.python_files.length === 1 ? "" : "s"} ·{" "}
          {d.dependency_files.length > 0 ? d.dependency_files.join(", ") : "no dependency files"}
        </p>
      </header>

      <hr className="rule rule-strong" />

      <section className="grid" aria-labelledby="scan-h">
        <div className="c-1-4"><div className="label" id="scan-h">Scan</div></div>
        <div className="c-5-8">
          {current ? (
            <>
              <div className="sev-row" role="group" aria-label="Findings by severity">
                {SEVERITIES.map((s) => {
                  const n = current.by_severity[s] ?? 0;
                  const hot = n > 0 && (s === "critical" || s === "high");
                  return (
                    <div key={s} className="sev">
                      <div className={"sev-num mono-count" + (hot ? " accent" : n === 0 ? " zero" : "")}>{n}</div>
                      <div className="label">{s}</div>
                    </div>
                  );
                })}
              </div>
              <p className="scan-line">
                <span className="mono-count">{current.finding_count}</span> finding{current.finding_count === 1 ? "" : "s"} · scan #{current.id} ·{" "}
                {stamp(current.finished_at ?? current.started_at)}
              </p>
            </>
          ) : (
            <p className="lead">Not scanned yet. Run a scan to look for security risks, programming errors and vulnerable dependencies.</p>
          )}

          <p className="actions">
            <button className="btn btn-primary" onClick={runScan} disabled={scanning}>
              {scanning ? "Scanning…" : current ? "Scan again" : "Run scan"}
            </button>
            {current && (
              <>
                <button className="btn" onClick={() => report(false)}>Open report</button>
                <button className="btn" onClick={() => report(true)}>Download report</button>
              </>
            )}
          </p>
          {error && <p className="login-error" role="alert">{error}</p>}
          {warnings.length > 0 && (
            <ul className="warnings">{warnings.map((w, i) => <li key={i}>{w}</li>)}</ul>
          )}

          {scans.length > 1 && (
            <div className="history">
              <div className="label">Earlier scans</div>
              <ol>
                {scans.map((s) => (
                  <li key={s.id}>
                    <button className="history-item" onClick={() => setScanId(s.id)} aria-current={s.id === scanId ? "true" : undefined}>
                      <span>#{s.id} · {stamp(s.finished_at ?? s.started_at)}</span>
                      <span className="mono-count">{s.finding_count} finding{s.finding_count === 1 ? "" : "s"}</span>
                    </button>
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
      </section>

      <hr className="rule" />

      <section className="grid" aria-labelledby="files-h">
        <div className="c-1-4"><div className="label" id="files-h">Files</div></div>
        <div className="c-5-8">
          {project.tree.children?.length ? <Tree node={project.tree} /> : <p className="muted">This project has no files.</p>}
        </div>
      </section>

      {scanId !== null && (
        <>
          <hr className="rule rule-strong" />
          <section aria-label="Findings">
            <FindingsSection key={scanId} projectId={projectId} scanId={scanId} />
          </section>
        </>
      )}
    </main>
  );
}