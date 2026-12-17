import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from services.osv_client import query_batch, OSVError

FIXTURE=json.loads((Path(__file__).parent / "fixtures/osv_detail.json").read_text())

def test_batch_request_detail_fetch_and_duplicate_removal(monkeypatch):
    calls=[]
    def fake_post(url, json, timeout):
        calls.append((url,json,timeout))
        return SimpleNamespace(status_code=200,raise_for_status=lambda:None,json=lambda:{"results":[{"vulns":[{"id":"GHSA-X"},{"id":"GHSA-X"}]}]})
    def fake_get(url,timeout):
        assert url.endswith("/GHSA-X")
        return SimpleNamespace(raise_for_status=lambda:None,json=lambda:{**FIXTURE,"id":"GHSA-X"})
    monkeypatch.setattr("services.osv_client.requests.post",fake_post)
    monkeypatch.setattr("services.osv_client.requests.get",fake_get)
    findings=query_batch([{"name":"Flask","version":"3.1.0"}])
    assert calls[0][1] == {"queries":[{"package":{"name":"Flask","ecosystem":"PyPI"},"version":"3.1.0"}]}
    assert len(findings)==1 and findings[0]["id"]=="GHSA-X"

def test_batch_network_failure(monkeypatch):
    import requests
    monkeypatch.setattr("services.osv_client.requests.post",lambda *a,**k: (_ for _ in ()).throw(requests.Timeout()))
    with pytest.raises(OSVError): query_batch([{"name":"Flask","version":"3.1.0"}])

def test_detail_failure_is_reported(monkeypatch):
    monkeypatch.setattr("services.osv_client.requests.post",lambda *a,**k:SimpleNamespace(status_code=200,raise_for_status=lambda:None,json=lambda:{"results":[{"vulns":[{"id":"GHSA-X"}]}]}))
    import requests
    monkeypatch.setattr("services.osv_client.requests.get",lambda *a,**k: (_ for _ in ()).throw(requests.ConnectionError()))
    with pytest.raises(OSVError): query_batch([{"name":"Flask","version":"3.1.0"}])
