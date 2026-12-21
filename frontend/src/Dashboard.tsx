import { authFetch } from "./auth/api";
import { useEffect, useState } from "react";

type Counts = Record<string, number>;

type DashboardData = {
  project_name: string;
  scan_count: number;
  latest: {
    scan_id: number;
    total: number;
    by_severity: Counts;
    by_category: Counts;
    confirmed: number;
  } | null;
  changes: { applied: number; proposed: number; rejected: number; restored: number };
  history: {
    scan_id: number;
    status: string;
    started_at: string | null;
    total: number;
    by_severity: Counts;
  }[];
};

const SEVERITY_COLORS: Record<string, string> = {
  critical: "#b00020",
  high: "#e65100",
  medium: "#f9a825",
  low: "#2e7d32",
  info: "#607d8b",
};

const card = {
  background: "#f4f4f4",
  color: "#222",
  borderRadius: 8,
  padding: "12px 16px",
  minWidth: 130,
} as const;

function Card({ label, value }: { label: string; value: number | string }) {
  return (
    <div style={card}>
      <div style={{ fontSize: 28, fontWeight: 700 }}>{value}</div>
      <div style={{ fontSize: 13, color: "#555" }}>{label}</div>
    </div>
  );
}

export default function Dashboard({
  api,
  projectId,
  refresh,
}: {
  api: string;
  projectId: number;
  refresh: number; // change this number to reload the dashboard
}) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    authFetch(`${api}/projects/${projectId}/dashboard`)
      .then(async (r) => {
        const d = await r.json();
        if (!r.ok) throw new Error(d.detail ?? "Could not load the dashboard");
        setData(d);
        setError("");
      })
      .catch((e) => setError(e instanceof Error ? e.message : "Could not load the dashboard"));
  }, [api, projectId, refresh]);

  if (error) return <p style={{ color: "crimson" }}>Dashboard error: {error}</p>;
  if (!data || !data.latest) return null;

  const { latest } = data;
  const maxSeverity = Math.max(1, ...Object.values(latest.by_severity));
  const serious = (latest.by_severity.critical ?? 0) + (latest.by_severity.high ?? 0);

  return (
    <div style={{ marginTop: 24 }}>
      <h3>Dashboard</h3>

      <div style={{ display: "flex", gap: 12, flexWrap: "wrap" }}>
        <Card label="Total findings" value={latest.total} />
        <Card label="Critical + high" value={serious} />
        <Card label="Confirmed (proven)" value={latest.confirmed} />
        <Card label="Fixes applied" value={data.changes.applied} />
        <Card label="Scans run" value={data.scan_count} />
      </div>

      <h4 style={{ marginBottom: 6 }}>Findings by severity (latest scan)</h4>
      <div style={{ ...card, padding: 12 }}>
        {Object.entries(latest.by_severity).map(([sev, n]) => (
          <div key={sev} style={{ display: "flex", alignItems: "center", gap: 8, margin: "4px 0" }}>
            <span style={{ width: 70, fontSize: 13 }}>{sev}</span>
            <div
              style={{
                height: 14,
                width: `${(n / maxSeverity) * 100}%`,
                minWidth: n > 0 ? 4 : 0,
                background: SEVERITY_COLORS[sev] ?? "#888",
                borderRadius: 3,
              }}
            />
            <span style={{ fontSize: 13 }}>{n}</span>
          </div>
        ))}
      </div>

      <h4 style={{ marginBottom: 6 }}>Scan history</h4>
      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
        <thead>
          <tr style={{ textAlign: "left", borderBottom: "1px solid #888" }}>
            <th>Scan</th>
            <th>Started</th>
            <th>Status</th>
            <th>Total</th>
            <th>Critical</th>
            <th>High</th>
            <th>Medium</th>
            <th>Low</th>
          </tr>
        </thead>
        <tbody>
          {data.history.map((h) => (
            <tr key={h.scan_id} style={{ borderBottom: "1px solid #ddd" }}>
              <td>#{h.scan_id}</td>
              <td>{h.started_at ? new Date(h.started_at).toLocaleString() : "-"}</td>
              <td>{h.status}</td>
              <td>{h.total}</td>
              <td>{h.by_severity.critical}</td>
              <td>{h.by_severity.high}</td>
              <td>{h.by_severity.medium}</td>
              <td>{h.by_severity.low}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}