import { authFetch } from "./auth/api";
// Step 7: review a fix as a diff, accept, reject, restore, verify, and see the history.
import { useCallback, useEffect, useState } from "react";
import type { FixResult } from "./AiPanels";
import { DiffViewer, type DiffRow } from "./DiffViewer";

type Run = { passed: number; failed: number; errors: number; skipped: number; timed_out: boolean };

type Verification = {
  label: "verified" | "not_fixed" | "regression" | "inconclusive";
  meaning: string;
  reason: string;
  isolation: string;
  runs: Record<string, Run>;
  security_test: string | null;
};

type Change = {
  id: number;
  title: string;
  file: string;
  line_start: number;
  status: string;
  verified: boolean;
  updated_at: string;
  rows?: DiffRow[];
  verification?: Verification | null;
};

const box = {
  marginTop: 12, padding: 12, background: "#fff", color: "#222",
  border: "1px solid #bbb", borderRadius: 6,
} as const;
const btn = { marginRight: 8, padding: "4px 12px", cursor: "pointer" } as const;

// [background, text colour, title] for each of the four outcomes
const LABEL_STYLE: Record<string, [string, string, string]> = {
  verified: ["#e8f5e9", "#1b5e20", "Verified"],
  not_fixed: ["#ffebee", "#b71c1c", "Not fixed"],
  regression: ["#fff3e0", "#bf360c", "Regression"],
  inconclusive: ["#eceff1", "#37474f", "Inconclusive"],
};

function RunLine({ runs, name, text }: { runs: Record<string, Run>; name: string; text: string }) {
  const r = runs[name];
  if (!r) return null;
  return (
    <div>
      {text}: {r.passed} passed, {r.failed} failed
      {r.skipped ? `, ${r.skipped} skipped` : ""}
      {r.timed_out ? " (time limit hit)" : ""}
    </div>
  );
}

export function VerificationPanel({ v }: { v: Verification }) {
  const [bg, fg, title] = LABEL_STYLE[v.label];
  return (
    <div style={{ marginTop: 10, padding: 10, borderRadius: 4, background: bg, color: fg }}>
      <b>Verification: {title}</b>
      <div>{v.meaning}</div>
      <div style={{ fontSize: 13 }}>{v.reason}</div>
      <div style={{ marginTop: 6, fontSize: 13 }}>
        <RunLine runs={v.runs} name="baseline_normal" text="Normal tests before the fix" />
        <RunLine runs={v.runs} name="patched_normal" text="Normal tests after the fix" />
        <RunLine runs={v.runs} name="baseline_security" text="Security test before the fix" />
        <RunLine runs={v.runs} name="patched_security" text="Security test after the fix" />
      </div>
      <div style={{ marginTop: 6, fontSize: 12 }}>Run environment: {v.isolation}</div>
      {v.security_test && (
        <details style={{ marginTop: 6, fontSize: 12 }}>
          <summary>Show the generated security test</summary>
          <pre style={{ whiteSpace: "pre-wrap", color: "#222", background: "#fff", padding: 8 }}>{v.security_test}</pre>
        </details>
      )}
    </div>
  );
}

export function ChangeReview(props: {
  api: string;
  scanId: number;
  findingId: string;
  fix: FixResult;
  onChanged: () => void;
}) {
  const { api, scanId, findingId, fix, onChanged } = props;
  const [change, setChange] = useState<Change | null>(null);
  const [verification, setVerification] = useState<Verification | null>(null);
  const [busy, setBusy] = useState("");
  const [err, setErr] = useState("");

  const call = async (path: string, init: RequestInit) => {
    const r = await authFetch(`${api}${path}`, init);
    const d = await r.json();
    if (!r.ok) throw new Error(typeof d.detail === "string" ? d.detail : "The fix was refused by the checks");
    return d;
  };

  const run = async (name: string, fn: () => Promise<void>) => {
    setBusy(name);
    setErr("");
    try {
      await fn();
      onChanged();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy("");
    }
  };

  const propose = () =>
    run("propose", async () => {
      const { line_start, line_end, replacement_code, imports, explanation, alternatives } = fix;
      setChange(await call(`/scans/${scanId}/findings/${findingId}/changes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ line_start, line_end, replacement_code, imports, explanation, alternatives }),
      }));
    });

  const act = (action: string) =>
    run(action, async () => setChange(await call(`/changes/${change!.id}/${action}`, { method: "POST" })));

  const verify = () =>
    run("verify", async () => setVerification(await call(`/changes/${change!.id}/verify`, { method: "POST" })));

  if (!fix.accepted) return null; // a fix that failed the checks can never be reviewed or applied

  return (
    <div style={box}>
      <b>Review and apply</b>
      {err && <div style={{ color: "#b71c1c", margin: "6px 0" }}>{err}</div>}
      {!change ? (
        <p style={{ margin: "6px 0" }}>
          <button style={btn} disabled={!!busy} onClick={propose}>Review as diff</button>
        </p>
      ) : (
        <>
          <p style={{ margin: "6px 0" }}>
            Status: <b>{change.status}</b>. Accepting changes a working copy only; your uploaded files are never modified.
          </p>
          <DiffViewer rows={change.rows ?? []} />
          <p style={{ margin: "8px 0" }}>
            <button style={btn} disabled={!!busy || change.status !== "proposed"} onClick={() => act("accept")}>Accept</button>
            <button style={btn} disabled={!!busy || change.status !== "proposed"} onClick={() => act("reject")}>Reject</button>
            <button style={btn} disabled={!!busy || change.status !== "applied"} onClick={() => act("restore")}>Restore original</button>
            <button style={btn} disabled={!!busy} onClick={verify}>
              {busy === "verify" ? "Running tests..." : "Verify fix"}
            </button>
          </p>
          {verification && <VerificationPanel v={verification} />}
        </>
      )}
    </div>
  );
}

export function ChangeHistory({ api, projectId, refresh }: { api: string; projectId: number; refresh: number }) {
  const [rows, setRows] = useState<Change[]>([]);

  const load = useCallback(() => {
    authFetch(`${api}/projects/${projectId}/changes`)
      .then((r) => r.json())
      .then(setRows)
      .catch(() => setRows([]));
  }, [api, projectId]);

  useEffect(load, [load, refresh]);

  return (
    <div style={box}>
      <b>Change history</b>
      {rows.length === 0 ? (
        <p style={{ color: "#666" }}>No changes proposed yet.</p>
      ) : (
        <table style={{ width: "100%", marginTop: 6, fontSize: 14 }}>
          <thead>
            <tr style={{ textAlign: "left" }}>
              <th>#</th><th>Finding</th><th>File</th><th>Status</th><th>Verified</th><th>Updated</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((c) => (
              <tr key={c.id}>
                <td>{c.id}</td>
                <td>{c.title}</td>
                <td>{c.file}:{c.line_start}</td>
                <td>{c.status}</td>
                <td>{c.verified ? "yes" : "no"}</td>
                <td>{new Date(c.updated_at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}