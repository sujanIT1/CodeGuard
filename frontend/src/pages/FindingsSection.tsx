// Findings, AI help and change review for ONE scan. Moved out of App.tsx in 9.8b; restyled in 9.9.
import { useEffect, useState } from "react";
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

const SEVERITIES: [string, string][] = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["info", "Info"]];
const CATEGORIES: [string, string][] = [["security", "Security"], ["programming_error", "Errors"], ["code_quality", "Quality"], ["refactor_suggestion", "Refactor"]];
const CONFIDENCES: [string, string][] = [["confirmed", "Confirmed"], ["likely", "Likely"], ["needs_review", "Needs review"]];
const ROLE_LABEL: Record<string, string> = { source: "Source", propagation: "Passed along", sink: "Sink" };

type Filters = { category: string; severity: string; confidence: string };

const matches = (f: Finding, x: Filters) =>
  (x.category === "all" || f.category === x.category) &&
  (x.severity === "all" || f.severity === x.severity) &&
  (x.confidence === "all" || f.confidence === x.confidence);

/** A row of filter buttons. The counts respect the OTHER two filters, so they always add up to what you will see. */
function Chips(props: {
  label: string;
  options: [string, string][];
  value: string;
  onChange: (v: string) => void;
  count: (key: string) => number;
  total: number;
}) {
  const { label, options, value, onChange, count, total } = props;
  return (
    <div className="chips" role="group" aria-label={label}>
      <span className="label">{label}</span>
      <button className="chip" aria-pressed={value === "all"} onClick={() => onChange("all")}>
        All <span className="chip-n">{total}</span>
      </button>
      {options.map(([key, text]) => {
        const n = count(key);
        return (
          <button key={key} className="chip" aria-pressed={value === key} disabled={n === 0 && value !== key} onClick={() => onChange(key)}>
            {text} <span className="chip-n">{n}</span>
          </button>
        );
      })}
    </div>
  );
}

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

  const filters: Filters = { category: fCategory, severity: fSeverity, confidence: fConfidence };
  const visibleFindings = findings.filter((f) => matches(f, filters));
  const countWith = (patch: Partial<Filters>) => findings.filter((f) => matches(f, { ...filters, ...patch })).length;
  const clearFilters = () => {
    setFCategory("all");
    setFSeverity("all");
    setFConfidence("all");
  };

  return (
    <div>
      {/* 8.2: dashboard (reloads after every scan and every accepted/rejected change). Restyled in 9.10. */}
      <Dashboard api={API} projectId={projectId} refresh={scanId * 1000 + historyTick} />

      <section className="grid findings-head" aria-labelledby="findings-h">
        <div className="c-1-4">
          <div className="label" id="findings-h">Findings</div>
          <p className="mono-count lead">
            {visibleFindings.length}
            {visibleFindings.length !== findings.length && <span className="of"> of {findings.length}</span>}
          </p>
        </div>
        <div className="c-5-8 filters">
          <Chips label="Severity" options={SEVERITIES} value={fSeverity} onChange={setFSeverity}
                 count={(k) => countWith({ severity: k })} total={countWith({ severity: "all" })} />
          <Chips label="Category" options={CATEGORIES} value={fCategory} onChange={setFCategory}
                 count={(k) => countWith({ category: k })} total={countWith({ category: "all" })} />
          <Chips label="Confidence" options={CONFIDENCES} value={fConfidence} onChange={setFConfidence}
                 count={(k) => countWith({ confidence: k })} total={countWith({ confidence: "all" })} />
        </div>
      </section>

      {findings.length === 0 && <p className="empty">Nothing was flagged in this scan.</p>}
      {findings.length > 0 && visibleFindings.length === 0 && (
        <p className="empty">
          No findings match these filters.{" "}
          <button className="linklike" onClick={clearFilters}>Clear filters</button>
        </p>
      )}

      {visibleFindings.length > 0 && (
        <ul className="find-list">
          {visibleFindings.map((f) => {
            const open = openId === f.id;
            const hot = f.severity === "critical" || f.severity === "high";
            return (
              <li key={f.id} className={"find" + (open ? " open" : "")}>
                <button className="find-row" aria-expanded={open} onClick={() => setOpenId(open ? null : f.id)}>
                  <span><span className={"tag" + (hot ? " tag-accent" : "")}>{f.severity}</span></span>
                  <span className="find-main">
                    <span className="find-title">{f.title}</span>
                    <span className="find-msg">{f.message}</span>
                  </span>
                  <span className="find-where">{f.file}:{f.line_start}</span>
                </button>

                {open && (
                  <div className="find-detail">
                    <p className="find-meta">
                      {f.category.replace("_", " ")} · {f.detection_method} · {f.confidence.replace("_", " ")}
                    </p>

                    <div className="label">Code · {f.file}</div>
                    <pre className="code">
                      {f.snippet.replace(/\n+$/, "").split("\n").map((line, i) => (
                        <div className="code-line" key={i}>
                          <span className="code-no">{f.line_start + i}</span>
                          <span>{line}</span>
                        </div>
                      ))}
                    </pre>

                    <div className="label">How the data gets there</div>
                    {f.evidence.length > 0 ? (
                      <ol className="path">
                        {f.evidence.map((s, i) => (
                          <li key={i} className={"path-step " + s.role}>
                            <span className="path-role">{ROLE_LABEL[s.role] ?? s.role}</span>
                            <span className="path-where">{s.file}:{s.line}</span>
                            <code className="path-code">{s.code}</code>
                          </li>
                        ))}
                      </ol>
                    ) : (
                      <p className="muted small">Pattern match only. No data-flow path was traced for this finding.</p>
                    )}

                    <div className="ai">
                      <div className="label">AI help</div>
                      <p className="actions">
                        {consent ? (
                          <>
                            <button className="btn" onClick={() => onExplain(f)} disabled={explainingId === f.id}>
                              {explainingId === f.id ? "Asking AI…" : "Explain this finding"}
                            </button>
                            {f.detection_method !== "osv" && (
                              <button className="btn btn-primary" onClick={() => onFix(f)} disabled={fixingId === f.id}>
                                {fixingId === f.id ? "Asking AI…" : "Suggest a fix"}
                              </button>
                            )}
                          </>
                        ) : (
                          <button className="btn" onClick={onExplainClick}>Explain with AI</button>
                        )}
                      </p>

                      {showConsent && llm && (
                        <div className="consent" role="group" aria-label="Send code to an AI?">
                          <b>Send code to an AI?</b>
                          {llm.configured ? (
                            <>
                              <p>
                                Provider: {llm.provider} ({llm.model}).{" "}
                                {llm.sends_code_off_device
                                  ? "The finding details and the nearby code lines will be sent to an external service."
                                  : "Everything stays on this computer (local model)."}
                              </p>
                              <p className="actions">
                                <button className="btn btn-primary" onClick={() => { setConsent(true); setShowConsent(false); }}>I agree</button>
                                <button className="btn" onClick={() => setShowConsent(false)}>Cancel</button>
                              </p>
                            </>
                          ) : (
                            <p>AI is not set up: {llm.error ?? "add ANTHROPIC_API_KEY to backend/.env"}</p>
                          )}
                        </div>
                      )}

                      {explainError && openId === f.id && <p className="login-error" role="alert">AI error: {explainError}</p>}

                      {explanations[f.id] && <ExplanationPanel data={explanations[f.id]} />}
                      {fixes[f.id] && <FixPanel data={fixes[f.id]} file={f.file} />}
                      {/* 7.3b: review the fix as a diff, accept, reject, restore. Restyled in 9.9c. */}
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
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}

      {/* 7.3b: history of proposed and applied changes. Restyled in 9.9c. */}
      <ChangeHistory api={API} projectId={projectId} refresh={historyTick} />
    </div>
  );
}