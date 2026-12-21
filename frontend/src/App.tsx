import { Fragment, useEffect, useState } from "react";
import type { ChangeEvent } from "react";
import { ExplanationPanel, FixPanel } from "./AiPanels";
import type { Explanation, FixResult } from "./AiPanels";
import { ChangeHistory, ChangeReview } from "./ChangePanel"; // 7.3b
import Dashboard from "./Dashboard"; // 8.2

import { API, authFetch } from "./auth/api";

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

type EvidenceStep = { role: string; file: string; line: number; code: string };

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
  evidence: EvidenceStep[];
};

type ScanSummary = {
  scan_id: number;
  finding_count: number;
  python_files_scanned: number;
};

type LlmInfo = {
  configured: boolean;
  provider?: string;
  model?: string;
  sends_code_off_device?: boolean;
  error?: string;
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
  const [openId, setOpenId] = useState<string | null>(null);
  const [llm, setLlm] = useState<LlmInfo | null>(null);
  const [showConsent, setShowConsent] = useState(false);
  const [consent, setConsent] = useState(false);
  const [explanations, setExplanations] = useState<Record<string, Explanation>>({});
  const [explainingId, setExplainingId] = useState<string | null>(null);
  const [explainError, setExplainError] = useState("");
  const [fixes, setFixes] = useState<Record<string, FixResult>>({});
  const [fixingId, setFixingId] = useState<string | null>(null);
  const [historyTick, setHistoryTick] = useState(0); // 7.3b
  const [fCategory, setFCategory] = useState("all"); // 4.6b filters
  const [fSeverity, setFSeverity] = useState("all");
  const [fConfidence, setFConfidence] = useState("all");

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
    setOpenId(null);
    setExplanations({});
    setFixes({});
    setExplainError("");

    try {
      const form = new FormData();
      form.append("file", file);

      const uploadRes = await authFetch(`${API}/projects/upload`, {
        method: "POST",
        body: form,
      });
      const uploadData = await uploadRes.json();
      if (!uploadRes.ok) {
        throw new Error(uploadData.detail ?? "Upload failed");
      }

      const treeRes = await authFetch(`${API}/projects/${uploadData.project_id}/tree`);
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
      const scanRes = await authFetch(`${API}/projects/${result.project_id}/scan`, {
        method: "POST",
      });
      const scanData = await scanRes.json();
      if (!scanRes.ok) throw new Error(scanData.detail ?? "Scan failed");

      const fRes = await authFetch(`${API}/scans/${scanData.scan_id}/findings`);
      const fData = await fRes.json();
      if (!fRes.ok) throw new Error(fData.detail ?? "Could not load findings");

      setScan(scanData);
      setFindings(fData.findings);
      setOpenId(null);
      setExplanations({});
      setFixes({});
      setExplainError("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong");
    } finally {
      setScanning(false);
    }
  }

  async function onExplainClick() {
    try {
      const r = await authFetch(`${API}/llm/info`);
      setLlm(await r.json());
    } catch {
      setLlm({ configured: false, error: "Could not reach the backend" });
    }
    setShowConsent(true);
  }

  async function onExplain(f: Finding) {
    if (!scan) return;
    setExplainingId(f.id);
    setExplainError("");
    try {
      const r = await authFetch(`${API}/scans/${scan.scan_id}/findings/${f.id}/explain`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ consent: true }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.detail ?? "Explanation failed");
      setExplanations((prev) => ({ ...prev, [f.id]: d }));
      setExplainError("");
    } catch (e) {
      setExplainError(e instanceof Error ? e.message : "Explanation failed");
    } finally {
      setExplainingId(null);
    }
  }

  async function onFix(f: Finding) {
    if (!scan) return;
    setFixingId(f.id);
    setExplainError("");
    try {
      const r = await authFetch(`${API}/scans/${scan.scan_id}/findings/${f.id}/fix`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ consent: true }),
      });
      const d = await r.json();
      if (!r.ok) throw new Error(d.detail ?? "Fix proposal failed");
      setFixes((prev) => ({ ...prev, [f.id]: d }));
      setExplainError("");
    } catch (e) {
      setExplainError(e instanceof Error ? e.message : "Fix proposal failed");
    } finally {
      setFixingId(null);
    }
  }

  const visibleFindings = findings.filter(
    (f) =>
      (fCategory === "all" || f.category === fCategory) &&
      (fSeverity === "all" || f.severity === fSeverity) &&
      (fConfidence === "all" || f.confidence === fConfidence),
  );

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
            {/* 8.3: report export */}
            {scan && (
              <>
                <a
                  href={`${API}/scans/${scan.scan_id}/report`}
                  target="_blank"
                  rel="noreferrer"
                  style={{ marginLeft: 16 }}
                >
                  Open report
                </a>
                <a href={`${API}/scans/${scan.scan_id}/report?download=true`} style={{ marginLeft: 12 }}>
                  Download report (HTML)
                </a>
              </>
            )}
          </div>

          {/* 8.2: dashboard (reloads after every scan and every accepted/rejected change) */}
          {scan && (
            <Dashboard api={API} projectId={result.project_id} refresh={scan.scan_id * 1000 + historyTick} />
          )}

          {scan && (
            <div style={{ marginTop: 16 }}>
              <h3>
                Findings ({visibleFindings.length}
                {visibleFindings.length !== findings.length ? ` of ${findings.length}` : ""})
              </h3>
              {findings.length > 0 && (
                <div style={{ display: "flex", gap: 12, margin: "8px 0", flexWrap: "wrap" }}>
                  <label>
                    Category{" "}
                    <select value={fCategory} onChange={(e) => setFCategory(e.target.value)}>
                      <option value="all">all</option>
                      <option value="security">security</option>
                      <option value="programming_error">programming_error</option>
                      <option value="code_quality">code_quality</option>
                      <option value="refactor_suggestion">refactor_suggestion</option>
                    </select>
                  </label>
                  <label>
                    Severity{" "}
                    <select value={fSeverity} onChange={(e) => setFSeverity(e.target.value)}>
                      <option value="all">all</option>
                      <option value="critical">critical</option>
                      <option value="high">high</option>
                      <option value="medium">medium</option>
                      <option value="low">low</option>
                      <option value="info">info</option>
                    </select>
                  </label>
                  <label>
                    Confidence{" "}
                    <select value={fConfidence} onChange={(e) => setFConfidence(e.target.value)}>
                      <option value="all">all</option>
                      <option value="confirmed">confirmed</option>
                      <option value="likely">likely</option>
                      <option value="needs_review">needs_review</option>
                    </select>
                  </label>
                </div>
              )}
              {visibleFindings.length === 0 ? (
                <p>{findings.length === 0 ? "No findings." : "No findings match these filters."}</p>
              ) : (
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid #888" }}>
                      <th>Severity</th>
                      <th>Confidence</th>
                      <th>Category</th>
                      <th>File</th>
                      <th>Line</th>
                      <th>Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {visibleFindings.map((f) => (
                      <Fragment key={f.id}>
                        <tr
                          onClick={() => setOpenId(openId === f.id ? null : f.id)}
                          style={{ borderBottom: "1px solid #ddd", cursor: "pointer" }}
                        >
                          <td>{f.severity}</td>
                          <td>{f.confidence}</td>
                          <td>{f.category}</td>
                          <td style={{ fontFamily: "monospace" }}>{f.file}</td>
                          <td>{f.line_start}</td>
                          <td>{f.message}</td>
                        </tr>
                        {openId === f.id && (
                          <tr>
                            <td colSpan={6} style={{ background: "#f4f4f4", color: "#222", padding: 12 }}>
                              <div>
                                <b>{f.title}</b> ({f.detection_method})
                              </div>
                              <pre style={{ margin: "8px 0", whiteSpace: "pre-wrap" }}>{f.snippet}</pre>
                              {f.evidence.length > 0 ? (
                                <div>
                                  <b>Evidence path</b>
                                  {f.evidence.map((s, i) => (
                                    <div key={i} style={{ fontFamily: "monospace", marginTop: 4 }}>
                                      {i + 1}. [{s.role}] {s.file}:{s.line} &nbsp; {s.code}
                                    </div>
                                  ))}
                                </div>
                              ) : (
                                <div style={{ color: "#666" }}>No evidence path (pattern match only).</div>
                              )}

                              <div style={{ marginTop: 12 }}>
                                {consent ? (
                                  <>
                                    <button onClick={() => onExplain(f)} disabled={explainingId === f.id}>
                                      {explainingId === f.id ? "Asking AI..." : "Explain this finding"}
                                    </button>
                                    {f.detection_method !== "osv" && (
                                      <button
                                        onClick={() => onFix(f)}
                                        disabled={fixingId === f.id}
                                        style={{ marginLeft: 8 }}
                                      >
                                        {fixingId === f.id ? "Asking AI..." : "Suggest a fix"}
                                      </button>
                                    )}
                                  </>
                                ) : (
                                  <button onClick={onExplainClick}>Explain with AI</button>
                                )}

                                {showConsent && llm && (
                                  <div
                                    style={{
                                      marginTop: 8,
                                      padding: 12,
                                      border: "1px solid #888",
                                      borderRadius: 6,
                                    }}
                                  >
                                    <b>Send code to an AI?</b>
                                    {llm.configured ? (
                                      <>
                                        <p>
                                          Provider: {llm.provider} ({llm.model}).{" "}
                                          {llm.sends_code_off_device
                                            ? "The finding details and the nearby code lines will be sent to an external service."
                                            : "Everything stays on this computer (local model)."}
                                        </p>
                                        <button
                                          onClick={() => {
                                            setConsent(true);
                                            setShowConsent(false);
                                          }}
                                        >
                                          I agree
                                        </button>
                                        <button
                                          onClick={() => setShowConsent(false)}
                                          style={{ marginLeft: 8 }}
                                        >
                                          Cancel
                                        </button>
                                      </>
                                    ) : (
                                      <p>
                                        AI is not set up:{" "}
                                        {llm.error ?? "add ANTHROPIC_API_KEY to backend/.env"}
                                      </p>
                                    )}
                                  </div>
                                )}

                                {explainError && openId === f.id && (
                                  <p style={{ color: "crimson" }}>AI error: {explainError}</p>
                                )}

                                {explanations[f.id] && <ExplanationPanel data={explanations[f.id]} />}
                                {fixes[f.id] && <FixPanel data={fixes[f.id]} file={f.file} />}
                                {/* 7.3b: review the fix as a diff, accept, reject, restore */}
                                {fixes[f.id] && scan && (
                                  <ChangeReview
                                    api={API}
                                    scanId={scan.scan_id}
                                    findingId={f.id}
                                    fix={fixes[f.id]}
                                    onChanged={() => setHistoryTick((t) => t + 1)}
                                  />
                                )}
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          )}

          {/* 7.3b: history of proposed and applied changes */}
          {scan && <ChangeHistory api={API} projectId={result.project_id} refresh={historyTick} />}
        </div>
      )}
    </div>
  );
}