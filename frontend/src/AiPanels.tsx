// Step 6.7: AI explanation panel and fix panel (with the 4 validation gates).

export type Explanation = {
  summary: string;
  why_vulnerable: string;
  attack_example: string;
  impact: string;
  recommended_fix: string;
  references: string[];
  warnings?: string[];
};

export type Gate = { name: string; passed: boolean; detail: string };

export type FixResult = {
  line_start: number;
  line_end: number;
  replacement_code: string;
  imports: string[];
  explanation: string;
  alternatives: string[];
  original_code: string;
  accepted: boolean;
  validation: { ok: boolean; gates: Gate[] };
  warnings?: string[];
};

const GATE_LABELS: [string, string][] = [
  ["parses", "Patched file is valid Python"],
  ["only_allowed_lines", "Only the allowed lines changed"],
  ["keeps_calls", "The risky call is kept, not just deleted"],
  ["finding_gone", "The finding disappears on re-scan"],
  ["no_new_ruff_errors", "No new Ruff errors"],
];

const box = {
  marginTop: 12,
  padding: 12,
  background: "#fff",
  color: "#222",
  border: "1px solid #bbb",
  borderRadius: 6,
} as const;

function Warnings({ items }: { items?: string[] }) {
  if (!items || items.length === 0) return null;
  return (
    <div style={{ background: "#fff3cd", color: "#664d03", padding: 8, borderRadius: 4, marginBottom: 8 }}>
      <b>Warning:</b>
      {items.map((w, i) => (
        <div key={i}>{w}</div>
      ))}
    </div>
  );
}

export function ExplanationPanel({ data }: { data: Explanation }) {
  return (
    <div style={box}>
      <b>AI explanation</b>
      <Warnings items={data.warnings} />
      <p><b>Summary:</b> {data.summary}</p>
      <p><b>Why it is vulnerable:</b> {data.why_vulnerable}</p>
      <p><b>Attack example:</b> {data.attack_example}</p>
      <p><b>Impact:</b> {data.impact}</p>
      <p><b>Recommended fix:</b> {data.recommended_fix}</p>
      {data.references.length > 0 && <p><b>References:</b> {data.references.join(", ")}</p>}
    </div>
  );
}

function CodeLines({ text, sign, bg }: { text: string; sign: string; bg: string }) {
  return (
    <>
      {text.split("\n").map((line, i) => (
        <div key={i} style={{ background: bg, fontFamily: "monospace", whiteSpace: "pre-wrap" }}>
          {sign} {line}
        </div>
      ))}
    </>
  );
}

export function FixPanel({ data, file }: { data: FixResult; file: string }) {
  const byName = new Map(data.validation.gates.map((g) => [g.name, g]));
  const accepted = data.accepted;

  return (
    <div style={{ ...box, borderColor: accepted ? "#2e7d32" : "#c62828", borderWidth: 2 }}>
      <b>AI fix proposal</b>
      <Warnings items={data.warnings} />

      <p
        style={{
          padding: 8,
          borderRadius: 4,
          background: accepted ? "#e8f5e9" : "#ffebee",
          color: accepted ? "#1b5e20" : "#b71c1c",
        }}
      >
        {accepted
          ? `All ${GATE_LABELS.length} checks passed. Review the change yourself before you use it.`
          : "Rejected: this fix did not pass all checks. Do not use it."}
      </p>

      <p style={{ marginBottom: 4 }}>
        <b>Change in {file}, lines {data.line_start}-{data.line_end}</b>
      </p>
      {data.imports.length > 0 && (
        <div style={{ marginBottom: 4 }}>
          <div style={{ color: "#555", fontSize: 13 }}>Add at the top of the file:</div>
          <CodeLines text={data.imports.join("\n")} sign="+" bg="#e6ffed" />
        </div>
      )}
      <CodeLines text={data.original_code} sign="-" bg="#ffeef0" />
      <CodeLines text={data.replacement_code} sign="+" bg="#e6ffed" />

      <p>{data.explanation}</p>

      <b>Checks</b>
      {GATE_LABELS.map(([name, label]) => {
        const g = byName.get(name);
        const mark = !g ? "–" : g.passed ? "✓" : "✗";
        const color = !g ? "#777" : g.passed ? "#2e7d32" : "#c62828";
        return (
          <div key={name} style={{ marginTop: 4 }}>
            <span style={{ color, fontWeight: 700 }}>{mark}</span> {label}
            {!g && <span style={{ color: "#777" }}> (not run)</span>}
            {g && !g.passed && g.detail && <div style={{ color, marginLeft: 18, fontSize: 13 }}>{g.detail}</div>}
          </div>
        );
      })}

      {data.alternatives.length > 0 && (
        <div style={{ marginTop: 8 }}>
          <b>Alternatives</b>
          <ul style={{ margin: "4px 0" }}>
            {data.alternatives.map((a, i) => (
              <li key={i}>{a}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
