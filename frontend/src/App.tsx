import { useEffect, useState } from "react";
import type { ChangeEvent } from "react";

const API = "http://127.0.0.1:8000";

type TreeNode = {
  name: string;
  path: string;
  type: "dir" | "file";
  size?: number;
  children?: TreeNode[];
};

type Detection = {
  primary_language: string | null;
  is_python_project: boolean;
  language_counts: Record<string, number>;
  python_files: string[];
  dependency_files: string[];
};

type TreeResponse = {
  project_id: number;
  name: string;
  detection: Detection;
  tree: TreeNode;
};

type Finding = {
  id: string;
  title: string;
  category: string;
  severity: string;
  confidence: string;
  file: string;
  line_start: number;
  line_end: number;
  snippet: string;
  detection_method: string;
  message: string;
};

type ScanSummary = {
  scan_id: number;
  finding_count: number;
  python_files_scanned: number;
};

function TreeView({ node, depth }: { node: TreeNode; depth: number }) {
  return (
    <div>
      <div style={{ paddingLeft: depth * 18, fontFamily: "monospace", fontSize: 14 }}>
        {node.type === "dir" ? "📁" : "📄"} {node.name}
        {node.type === "file" && node.size !== undefined && (
          <span style={{ color: "#888" }}> ({node.size} B)</span>
        )}
      </div>
      {node.children?.map((child) => (
        <TreeView key={child.path} node={child} depth={depth + 1} />
      ))}
    </div>
  );
}

export default function App() {
  const [backend, setBackend] = useState("checking...");
  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState<TreeResponse | null>(null);
  const [scanning, setScanning] = useState(false);
  const [scan, setScan] = useState<ScanSummary | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);

  useEffect(() => {
    fetch(`${API}/health`)
      .then((r) => r.json())
      .then((d) => setBackend(d.status))
      .catch(() => setBackend("unreachable"));
  }, []);

  function onFileChange(e: ChangeEvent<HTMLInputElement>) {
    setFile(e.target.files?.[0] ?? null);
    setError("");
  }

  async function onUpload() {
    if (!file) return;
    setLoading(true);
    setError("");
    setResult(null);
    setScan(null);
    setFindings([]);

    try {
      const form = new FormData();
      form.append("file", file);

      const uploadRes = await fetch(`${API}/projects/upload`, {
        method: "POST",
        body: form,
      });
      const uploadData = await uploadRes.json();
      if (!uploadRes.ok) {
        throw new Error(uploadData.detail ?? "Upload failed");
      }

      const treeRes = await fetch(`${API}/projects/${uploadData.project_id}/tree`);
      const treeData = await treeRes.json();
      if (!treeRes.ok) {
        throw new Error(treeData.detail ?? "Could not load the project tree");
      }
      setResult(treeData);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong");
    } finally {
      setLoading(false);
    }
  }

  async function onScan() {
    if (!result) return;
    setScanning(true);
    setError("");
    try {
      const scanRes = await fetch(`${API}/projects/${result.project_id}/scan`, {
        method: "POST",
      });
      const scanData = await scanRes.json();
      if (!scanRes.ok) throw new Error(scanData.detail ?? "Scan failed");

      const fRes = await fetch(`${API}/scans/${scanData.scan_id}/findings`);
      const fData = await fRes.json();
      if (!fRes.ok) throw new Error(fData.detail ?? "Could not load findings");

      setScan(scanData);
      setFindings(fData.findings);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong");
    } finally {
      setScanning(false);
    }
  }

  return (
    <div style={{ padding: 24, fontFamily: "sans-serif", maxWidth: 800, margin: "0 auto", textAlign: "left" }}>
      <h1>CODEGUARD</h1>
      <p>backend: {backend}</p>

      <h2>Upload a project</h2>
      <input type="file" accept=".zip" onChange={onFileChange} />
      <button onClick={onUpload} disabled={!file || loading} style={{ marginLeft: 8 }}>
        {loading ? "Uploading..." : "Upload"}
      </button>

      {error && (
        <p style={{ color: "crimson", marginTop: 16 }}>Error: {error}</p>
      )}

      {result && (
        <div style={{ marginTop: 24 }}>
          <h2>Project: {result.name}</h2>
          <ul>
            <li>Primary language: {result.detection.primary_language ?? "none detected"}</li>
            <li>Python project: {result.detection.is_python_project ? "yes" : "no"}</li>
            <li>Python files: {result.detection.python_files.length}</li>
            <li>
              Dependency files:{" "}
              {result.detection.dependency_files.length > 0
                ? result.detection.dependency_files.join(", ")
                : "none"}
            </li>
          </ul>

          <h3>File tree</h3>
          <div style={{ background: "#f4f4f4", color: "#222", padding: 12, borderRadius: 6 }}>
            <TreeView node={result.tree} depth={0} />
          </div>

          <div style={{ marginTop: 24 }}>
            <button onClick={onScan} disabled={scanning}>
              {scanning ? "Scanning..." : "Run scan"}
            </button>
          </div>

          {scan && (
            <div style={{ marginTop: 16 }}>
              <h3>Findings ({findings.length})</h3>
              {findings.length === 0 ? (
                <p>No findings.</p>
              ) : (
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid #888" }}>
                      <th>Severity</th>
                      <th>Category</th>
                      <th>File</th>
                      <th>Line</th>
                      <th>Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f) => (
                      <tr key={f.id} style={{ borderBottom: "1px solid #ddd" }}>
                        <td>{f.severity}</td>
                        <td>{f.category}</td>
                        <td style={{ fontFamily: "monospace" }}>{f.file}</td>
                        <td>{f.line_start}</td>
                        <td>{f.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
}