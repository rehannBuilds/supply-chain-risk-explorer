import json
from services.report_generator import json_report, csv_report

def test_exports():
    scan={"findings":[{"package":"x","version":"1","id":"OSV-1","severity":"Unknown","summary":"a,b","cves":[],"references":[]}]}
    assert json.loads(json_report(scan)) == scan
    assert '"a,b"' in csv_report(scan)
