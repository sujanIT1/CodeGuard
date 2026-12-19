// Step 7.1b: side-by-side diff viewer.

export type DiffRow = {
  left_no: number | null;
  left: string;
  right_no: number | null;
  right: string;
  kind: "same" | "changed" | "removed" | "added";
};

const COLORS = {
  same: "transparent",
  changed: "#fff8c5",
  removed: "#ffeef0",
  added: "#e6ffed",
};

const code = {
  fontFamily: "monospace",
  fontSize: 13,
  whiteSpace: "pre",
  padding: "0 6px",
  verticalAlign: "top",
} as const;

const num = { ...code, color: "#888", textAlign: "right" } as const;

export function DiffViewer({ rows }: { rows: DiffRow[] }) {
  return (
    <div style={{ overflowX: "auto", border: "1px solid #ddd", background: "#fff", color: "#222" }}>
      <table style={{ borderCollapse: "collapse", width: "100%" }}>
        <thead>
          <tr style={{ background: "#f3f3f3", fontSize: 12 }}>
            <th colSpan={2} style={{ textAlign: "left", padding: 4 }}>Original</th>
            <th colSpan={2} style={{ textAlign: "left", padding: 4 }}>Patched</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => {
            // An "added" row has nothing on the left, a "removed" row has nothing on the right.
            const leftBg = r.kind === "added" ? COLORS.same : COLORS[r.kind];
            const rightBg = r.kind === "removed" ? COLORS.same : COLORS[r.kind];
            return (
              <tr key={i}>
                <td style={{ ...num, background: leftBg }}>{r.left_no ?? ""}</td>
                <td style={{ ...code, background: leftBg, width: "50%" }}>{r.left}</td>
                <td style={{ ...num, background: rightBg }}>{r.right_no ?? ""}</td>
                <td style={{ ...code, background: rightBg, width: "50%" }}>{r.right}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}