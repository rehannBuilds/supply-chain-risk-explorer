import json
from pathlib import Path
from services.risk_analyzer import classify_severity, normalize_vulnerability

def test_severity_boundaries_and_missing():
    assert classify_severity({"severity":[{"score":"9.8"}]}) == "Critical"
    assert classify_severity({"severity":[{"score":"7.0"}]}) == "High"
    assert classify_severity({"severity":[{"score":"5"}]}) == "Medium"
    assert classify_severity({"severity":[{"score":"2"}]}) == "Low"
    assert classify_severity({}) == "Unknown"

def test_cvss_vector_is_not_mistaken_for_numeric_score():
    assert classify_severity({"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:L"}]}) == "Unknown"

def test_normalize_representative_osv_record():
    fixture=json.loads((Path(__file__).parent / "fixtures/osv_detail.json").read_text())
    finding=normalize_vulnerability(fixture,"Flask","3.1.0")
    assert finding["summary"].startswith("Flask uses fallback")
    assert finding["cves"] == ["CVE-2025-47278"]
    assert finding["affected"][0]["ranges"][0]["events"][-1] == {"fixed":"3.1.1"}
    assert finding["references"] == ["https://example.test/advisory"]
    assert finding["severity"] == "Low"

def test_missing_cvss_stays_unknown():
    assert normalize_vulnerability({"id":"OSV-X","aliases":[]},"x","1")["severity"] == "Unknown"
