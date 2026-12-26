// Step 6.7 + 9.9b: AI explanation panel and fix panel (with the validation gates).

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

function Warnings({ items }: { items?: string[] }) {
  if (!items || items.length === 0) return null;
  return (
    <div className="notice" role="note">
      <div className="label">Warning</div>
      {items.map((w, i) => (
        <p key={i}>{w}</p>
      ))}
    </div>
  );
}

export function ExplanationPanel({ data }: { data: Explanation }) {
  const rows: [string, string][] = [
    ["Why it is vulnerable", data.why_vulnerable],
    ["Attack example", data.attack_example],
    ["Impact", data.impact],
    ["Recommended fix", data.recommended_fix],
  ];
  return (
    <section className="ai-panel" aria-label="AI explanation">
      <div className="ai-head">
        <span className="label">AI explanation</span>
        <span className="tag">AI-written, check it</span>
      </div>
      <Warnings items={data.warnings} />
      <p className="ai-summary">{data.summary}</p>
      <dl className="facts-list">
        {rows.map(([term, text]) => (
          <div key={term} className="facts-row">
            <dt>{term}</dt>
            <dd>{text}</dd>
          </div>
        ))}
        {data.references.length > 0 && (
          <div className="facts-row">
            <dt>References</dt>
            <dd>{data.references.join(", ")}</dd>
          </div>
        )}
      </dl>
    </section>
  );
}

function DiffLines({ text, sign }: { text: string; sign: "+" | "-" }) {
  return (
    <>
      {text.split("\n").map((line, i) => (
        <div key={i} className={"diff-line " + (sign === "+" ? "add" : "del")}>
          <span className="diff-sign" aria-label={sign === "+" ? "added" : "removed"}>{sign}</span>
          <span>{line}</span>
        </div>
      ))}
    </>
  );
}

export function FixPanel({ data, file }: { data: FixResult; file: string }) {
  const byName = new Map(data.validation.gates.map((g) => [g.name, g]));
  const accepted = data.accepted;

  return (
    <section className="ai-panel" aria-label="AI fix proposal">
      <div className="ai-head">
        <span className="label">AI fix proposal</span>
        <span className="tag">AI-written, check it</span>
      </div>
      <Warnings items={data.warnings} />

      <p className={"verdict " + (accepted ? "ok" : "bad")} role="status">
        {accepted
          ? `All ${GATE_LABELS.length} checks passed. Review the change yourself before you use it.`
          : "Rejected: this fix did not pass all checks. Do not use it."}
      </p>

      <div className="label">{file} · lines {data.line_start}–{data.line_end}</div>
      <div className="diff">
        {data.imports.length > 0 && (
          <>
            <div className="diff-note">Add at the top of the file</div>
            <DiffLines text={data.imports.join("\n")} sign="+" />
            <div className="diff-note">Change</div>
          </>
        )}
        <DiffLines text={data.original_code} sign="-" />
        <DiffLines text={data.replacement_code} sign="+" />
      </div>

      <p className="ai-explain">{data.explanation}</p>

      <div className="label">Checks</div>
      <ul className="gates">
        {GATE_LABELS.map(([name, label]) => {
          const g = byName.get(name);
          const state = !g ? "skip" : g.passed ? "pass" : "fail";
          return (
            <li key={name} className={"gate " + state}>
              <span className="gate-mark" aria-label={state === "pass" ? "passed" : state === "fail" ? "failed" : "not run"}>
                {state === "pass" ? "✓" : state === "fail" ? "✗" : "–"}
              </span>
              <span>
                {label}
                {!g && <span className="gate-note"> (not run)</span>}
                {g && !g.passed && g.detail && <span className="gate-detail">{g.detail}</span>}
              </span>
            </li>
          );
        })}
      </ul>

      {data.alternatives.length > 0 && (
        <>
          <div className="label">Alternatives</div>
          <ul className="alts">
            {data.alternatives.map((a, i) => (
              <li key={i}>{a}</li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}