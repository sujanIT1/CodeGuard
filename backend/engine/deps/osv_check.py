"""Step 8.1: check pinned dependencies in requirements.txt against the OSV database."""
import os
import re
from pathlib import Path

import httpx

from app.schemas.finding import Category, Confidence, Finding, Severity
from engine.detectors.base import make_finding_id

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"
MAX_DETAIL_LOOKUPS = 30  # one request per vulnerability id; the rest get a default severity

PIN_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-+!]+)")
SEVERITY_MAP = {
    "CRITICAL": Severity.critical,
    "HIGH": Severity.high,
    "MODERATE": Severity.medium,
    "MEDIUM": Severity.medium,
    "LOW": Severity.low,
}


def parse_requirements(text: str) -> tuple[list[dict], int]:
    """Return (pinned packages, number of lines that are not pinned with ==)."""
    packages: list[dict] = []
    unpinned = 0
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = PIN_RE.match(line)
        if m:
            packages.append({"name": m.group(1), "version": m.group(2), "line": i, "text": line})
        else:
            unpinned += 1
    return packages, unpinned


def _severity(detail: dict) -> Severity:
    label = str((detail.get("database_specific") or {}).get("severity", "")).upper()
    return SEVERITY_MAP.get(label, Severity.medium)


def _fixed_version(detail: dict, package: str) -> str | None:
    for aff in detail.get("affected", []):
        if str(aff.get("package", {}).get("name", "")).lower() != package.lower():
            continue
        for rng in aff.get("ranges", []):
            for ev in rng.get("events", []):
                if "fixed" in ev:
                    return ev["fixed"]
    return None


def check_requirements_text(
    text: str, rel_path: str, client: httpx.Client | None = None
) -> tuple[list[Finding], list[str]]:
    """Look up every pinned package. Never raises: network problems become warnings."""
    packages, unpinned = parse_requirements(text)
    warnings: list[str] = []
    if unpinned:
        warnings.append(f"{rel_path}: {unpinned} dependency line(s) are not pinned with == and were not checked")
    if not packages:
        return [], warnings

    own_client = client is None
    client = client or httpx.Client(timeout=15.0)
    findings: list[Finding] = []
    try:
        queries = [
            {"package": {"name": p["name"], "ecosystem": "PyPI"}, "version": p["version"]}
            for p in packages
        ]
        resp = client.post(OSV_BATCH_URL, json={"queries": queries})
        resp.raise_for_status()
        results = resp.json().get("results", [])

        details: dict[str, dict] = {}
        lookups = 0
        for result in results:
            for v in result.get("vulns", []):
                vid = v["id"]
                if vid in details or lookups >= MAX_DETAIL_LOOKUPS:
                    continue
                lookups += 1
                try:
                    r = client.get(OSV_VULN_URL + vid)
                    r.raise_for_status()
                    details[vid] = r.json()
                except httpx.HTTPError:
                    details[vid] = {}

        for pkg, result in zip(packages, results):
            seen: set[str] = set()  # PYSEC and GHSA often describe the same vulnerability
            for v in result.get("vulns", []):
                vid = v["id"]
                d = details.get(vid, {})
                ids = {vid, *d.get("aliases", [])}
                if ids & seen:
                    continue
                seen |= ids
                fixed = _fixed_version(d, pkg["name"])
                summary = d.get("summary") or "known vulnerability"
                msg = f"known-vulnerability: {pkg['name']}=={pkg['version']} is affected by {vid}: {summary}"
                if fixed:
                    msg += f" (fixed in {fixed})"
                findings.append(Finding(
                    id=make_finding_id("osv", rel_path, pkg["line"], f"{pkg['name']}:{vid}"),
                    title=f"Vulnerable dependency: {pkg['name']} {pkg['version']}",
                    category=Category.security,
                    severity=_severity(d),
                    confidence=Confidence.confirmed,  # exact version matched a published advisory
                    file=rel_path,
                    line_start=pkg["line"],
                    line_end=pkg["line"],
                    snippet=pkg["text"],
                    detection_method="osv",
                    message=msg,
                ))
    except (httpx.HTTPError, ValueError, KeyError) as e:
        warnings.append(f"Dependency check skipped for {rel_path}: {e}")
        return [], warnings
    finally:
        if own_client:
            client.close()
    return findings, warnings


def scan_dependencies(source_dir: Path, dependency_files: list[str]) -> tuple[list[Finding], list[str]]:
    """Check every requirements.txt in the project. Set CODEGUARD_OFFLINE=1 to skip."""
    findings: list[Finding] = []
    warnings: list[str] = []
    if os.environ.get("CODEGUARD_OFFLINE") == "1":
        return findings, warnings
    for rel in dependency_files:
        if Path(rel).name != "requirements.txt":
            continue
        try:
            text = (source_dir / rel).read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            warnings.append(f"Could not read {rel}: {e}")
            continue
        f, w = check_requirements_text(text, rel)
        findings += f
        warnings += w
    return findings, warnings