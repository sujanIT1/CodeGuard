"""Step 8.3: build a self-contained HTML report for one scan.

Everything that comes from the scanned project (file names, code snippets, messages)
is untrusted, so every value goes through html.escape before it is placed in the page.
"""
import json
from html import escape

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_COLORS = {
    "critical": "#b00020", "high": "#e65100", "medium": "#f9a825",
    "low": "#2e7d32", "info": "#607d8b",
}

CSS = """
body{font-family:Arial,Helvetica,sans-serif;color:#222;max-width:900px;margin:24px auto;padding:0 16px;line-height:1.4}
h1{margin-bottom:0} h2{border-bottom:2px solid #ddd;padding-bottom:4px;margin-top:32px}
.meta{color:#555;margin-top:4px}
table{border-collapse:collapse;width:100%;font-size:14px}
th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f0f0f0}
.badge{color:#fff;border-radius:4px;padding:1px 8px;font-size:12px;text-transform:uppercase}
.finding{border:1px solid #ccc;border-radius:6px;padding:10px 14px;margin:12px 0;page-break-inside:avoid}
pre{background:#f4f4f4;padding:8px;border-radius:4px;white-space:pre-wrap;word-break:break-word}
code{font-family:Consolas,Menlo,monospace}
.note{background:#fff8e1;border:1px solid #f9a825;border-radius:6px;padding:10px 14px}
@media print{body{margin:0}}
"""


def _e(value) -> str:
    return escape(str(value), quote=True)


def _badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity, "#888")
    return f'<span class="badge" style="background:{color}">{_e(severity)}</span>'


def build_report(project_name: str, scan, findings: list, changes: list) -> str:
    """scan: Scan row, findings: FindingRecord rows, changes: ChangeRecord rows."""
    by_sev = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    confirmed = sum(1 for f in findings if f.confidence == "confirmed")
    started = scan.started_at.strftime("%Y-%m-%d %H:%M UTC") if scan.started_at else "-"

    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        f"<title>CODEGUARD report - {_e(project_name)}</title><style>{CSS}</style></head><body>",
        "<h1>CODEGUARD security report</h1>",
        f"<p class='meta'>Project: <b>{_e(project_name)}</b> &middot; Scan #{_e(scan.id)} "
        f"&middot; {_e(started)} &middot; Status: {_e(scan.status)}</p>",
        "<h2>Summary</h2>",
        f"<p>Total findings: <b>{len(findings)}</b> &middot; Confirmed with evidence: <b>{confirmed}</b></p>",
        "<table><tr>" + "".join(f"<th>{_e(s)}</th>" for s in SEVERITY_ORDER) + "</tr><tr>"
        + "".join(f"<td>{by_sev.get(s, 0)}</td>" for s in SEVERITY_ORDER) + "</tr></table>",
        "<h2>Findings</h2>",
    ]

    if not findings:
        parts.append("<p>No findings.</p>")

    ordered = sorted(
        findings,
        key=lambda f: (SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 99,
                       f.file, f.line_start),
    )
    for f in ordered:
        parts.append("<div class='finding'>")
        parts.append(f"<div>{_badge(f.severity)} <b>{_e(f.title)}</b></div>")
        parts.append(
            f"<div class='meta'><code>{_e(f.file)}:{_e(f.line_start)}</code> &middot; "
            f"category: {_e(f.category)} &middot; confidence: {_e(f.confidence)} "
            f"&middot; method: {_e(f.detection_method)}</div>"
        )
        parts.append(f"<p>{_e(f.message)}</p>")
        if f.snippet:
            parts.append(f"<pre><code>{_e(f.snippet)}</code></pre>")
        evidence = json.loads(f.evidence_json or "[]")
        if evidence:
            parts.append("<div><b>Evidence path</b><ol>")
            for step in evidence:
                parts.append(
                    f"<li>[{_e(step.get('role'))}] <code>{_e(step.get('file'))}:{_e(step.get('line'))}</code>"
                    f" &nbsp; <code>{_e(step.get('code'))}</code></li>"
                )
            parts.append("</ol></div>")
        parts.append("</div>")

    parts.append("<h2>Changes proposed and applied</h2>")
    if not changes:
        parts.append("<p>No changes were proposed.</p>")
    else:
        parts.append("<table><tr><th>Status</th><th>Finding</th><th>File</th><th>Lines</th></tr>")
        for c in changes:
            parts.append(
                f"<tr><td>{_e(c.status)}</td><td>{_e(c.title)}</td><td><code>{_e(c.file)}</code></td>"
                f"<td>{_e(c.line_start)}-{_e(c.line_end)}</td></tr>"
            )
        parts.append("</table>")

    parts.append(
        "<h2>Limits of this report</h2><div class='note'>"
        "<p>CODEGUARD uses rules, a simple taint analysis (one function at a time) and the OSV "
        "vulnerability database. It can miss problems and can report false alarms. "
        "Findings marked <i>likely</i> or <i>needs_review</i> were not proven. "
        "AI explanations and fixes are advisory; a person must review every change before it is used. "
        "Dependency checks cover only packages pinned with <code>==</code> in requirements.txt.</p></div>"
    )
    parts.append("</body></html>")
    return "".join(parts)