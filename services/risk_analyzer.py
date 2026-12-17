from typing import Any
import re

def classify_severity(vuln: dict[str, Any]) -> str:
    """Classify only explicit CVSS scores; never infer a score."""
    scores = []
    for item in vuln.get("severity", []) or []:
        try:
            raw = item.get("score")
            score = float(raw) if re.fullmatch(r"\s*\d+(?:\.\d+)?\s*", str(raw)) else None
            if 0 <= score <= 10:
                scores.append(score)
        except (TypeError, ValueError, AttributeError):
            continue
    if not scores:
        return "Unknown"
    score = max(scores)
    return "Critical" if score >= 9 else "High" if score >= 7 else "Medium" if score >= 4 else "Low"

def normalize_vulnerability(v: dict[str, Any], package: str, version: str) -> dict[str, Any]:
    refs = [x.get("url") for x in v.get("references", []) if isinstance(x, dict) and x.get("url")]
    aliases = v.get("aliases", []) or []
    affected = []
    for a in v.get("affected", []) or []:
        p = a.get("package", {}) or {}
        affected.append({"name": p.get("name", "Not available"), "ecosystem": p.get("ecosystem", "Not available"), "ranges": a.get("ranges", []), "versions": a.get("versions", [])})
    return {"id": v.get("id", "Not available"), "summary": v.get("summary") or "Not available", "details": v.get("details") or "Not available", "aliases": aliases, "cves": [x for x in aliases if x.upper().startswith("CVE-")], "references": refs, "affected": affected, "severity_data": v.get("severity", []) or [], "severity": classify_severity(v), "package": package, "version": version}
