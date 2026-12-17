import csv, io, json
from typing import Any

def json_report(scan: dict[str, Any]) -> str:
    return json.dumps(scan, indent=2, ensure_ascii=False)

def csv_report(scan: dict[str, Any]) -> str:
    out = io.StringIO(newline="")
    fields = ["package", "version", "id", "severity", "summary", "cves", "references"]
    writer = csv.DictWriter(out, fieldnames=fields)
    writer.writeheader()
    for f in scan.get("findings", []):
        writer.writerow({"package": f.get("package", "Not available"), "version": f.get("version", "Not available"), "id": f.get("id", "Not available"), "severity": f.get("severity", "Unknown"), "summary": f.get("summary", "Not available"), "cves": "; ".join(f.get("cves", [])), "references": "; ".join(f.get("references", []))})
    return out.getvalue()
