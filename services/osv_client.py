import requests
from config import OSV_URL, REQUEST_TIMEOUT
from services.risk_analyzer import normalize_vulnerability

class OSVError(Exception):
    pass

def query_batch(dependencies: list[dict[str, str]]) -> list[dict]:
    if not dependencies:
        return []
    payload = {"queries": [{"package": {"name": d["name"], "ecosystem": "PyPI"}, "version": d["version"]} for d in dependencies]}
    try:
        response = requests.post(OSV_URL, json=payload, timeout=REQUEST_TIMEOUT)
        if response.status_code == 429:
            raise OSVError("OSV rate limit reached. Please try again later.")
        response.raise_for_status()
        body = response.json()
        results = body.get("results")
        if not isinstance(results, list) or len(results) != len(dependencies):
            raise OSVError("OSV returned an unexpected response.")
    except OSVError:
        raise
    except (requests.RequestException, ValueError, AttributeError) as exc:
        raise OSVError("Could not complete vulnerability lookup. Please try again.") from exc
    findings = []
    seen = set()
    for dep, result in zip(dependencies, results):
        for vuln in result.get("vulns", []) or []:
            vuln_id = vuln.get("id")
            if not vuln_id or (dep["name"].casefold(), dep["version"], vuln_id) in seen:
                continue
            seen.add((dep["name"].casefold(), dep["version"], vuln_id))
            # querybatch deliberately returns only id/modified stubs. Fetch the canonical record.
            try:
                detail = requests.get(f"https://api.osv.dev/v1/vulns/{vuln_id}", timeout=REQUEST_TIMEOUT)
                detail.raise_for_status()
                full_vuln = detail.json()
                if not isinstance(full_vuln, dict) or full_vuln.get("id") != vuln_id:
                    raise ValueError("Unexpected OSV vulnerability detail")
            except (requests.RequestException, ValueError) as exc:
                raise OSVError("OSV found vulnerabilities but could not retrieve their details. Please retry.") from exc
            findings.append(normalize_vulnerability(full_vuln, dep["name"], dep["version"]))
    return findings
