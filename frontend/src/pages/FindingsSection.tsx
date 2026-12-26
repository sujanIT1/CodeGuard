// Findings, AI help and change review for ONE scan. Moved out of App.tsx in 9.8b; restyled in 9.9.
import { Fragment, useEffect, useState } from "react";
import { ExplanationPanel, FixPanel } from "../AiPanels";
import type { Explanation, FixResult } from "../AiPanels";
import { ChangeHistory, ChangeReview } from "../ChangePanel";
import Dashboard from "../Dashboard";
import { API, authFetch } from "../auth/api";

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

type LlmInfo = {
  configured: boolean;
  provider?: string;
  model?: string;
  sends_code_off_device?: boolean;
  error?: string;
};

export default function FindingsSection({ projectId, scanId }: { projectId: number; scanId: number }) {
  const [findings, setFindings] = useState<Finding[] | null>(null);
  const [loadError, setLoadError] = useState("");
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

  // The parent gives this component a new `key` for every scan, so this runs once per scan.
  useEffect(() => {
    let alive = true;
    authFetch(`${API}/scans/${scanId}/findings`)
      .then(async (r) => {
        const d = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(d.detail ?? "Could not load findings");
        if (alive) setFindings(d.findings);
      })
      .catch((e) => {
        if (alive) setLoadError(e instanceof Error ? e.message : "Could not load findings");
      });
    return () => {
      alive = false;
    };
  }, [scanId]);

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
    setExplainingId(f.id);
    setExplainError("");
    try {
      const r = await authFetch(`${API}/scans/${scanId}/findings/${f.id}/explain`, {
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
    setFixingId(f.id);
    setExplainError("");
    try {
      const r = await authFetch(`${API}/scans/${scanId}/findings/${f.id}/fix`, {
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

  if (loadError) return <p className="login-error" role="alert">{loadError}</p>;
  if (!findings) return <p className="muted">Loading findings…</p>;

  const visibleFindings = findings.filter(
    (f) =>
      (fCategory === "all" || f.category === fCategory) &&
      (fSeverity === "all" || f.severity === fSeverity) &&
      (fConfidence === "all" || f.confidence === fConfidence),
  );

  return (
    <div style={{ fontFamily: "sans-serif" }}>
      {/* 8.2: dashboard (reloads after every scan and every accepted/rejected change) */}
      <Dashboard api={API} projectId={projectId} refresh={scanId * 1000 + historyTick} />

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
                                  <button onClick={() => setShowConsent(false)} style={{ marginLeft: 8 }}>
                                    Cancel
                                  </button>
                                </>
                              ) : (
                                <p>
                                  AI is not set up: {llm.error ?? "add ANTHROPIC_API_KEY to backend/.env"}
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
                          {fixes[f.id] && (
                            <ChangeReview
                              api={API}
                              scanId={scanId}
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

      {/* 7.3b: history of proposed and applied changes */}
      <ChangeHistory api={API} projectId={projectId} refresh={historyTick} />
    </div>
  );
}