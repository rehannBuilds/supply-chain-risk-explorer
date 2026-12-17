import json
from app import create_app
from database.models import get_scan
import app as app_module

def test_routes_persistence_and_exports(tmp_path, monkeypatch):
    path=str(tmp_path / "test.db")
    monkeypatch.setattr(app_module, "query_batch", lambda deps: [{"package":"requests","version":"1.0","id":"OSV-X","summary":"test","details":"Not available","aliases":[],"cves":[],"references":[],"affected":[],"severity":"Unknown"}])
    client=create_app({"TESTING":True,"DATABASE_PATH":path,"SECRET_KEY":"test"}).test_client()
    response=client.post("/scan",data={"requirements":"requests==1.0"},follow_redirects=True)
    assert response.status_code == 200 and b"OSV-X" in response.data
    record=get_scan(path,1)
    assert record["finding_count"] == 1
    assert json.loads(client.get("/scan/1/export/json").data)["finding_count"] == 1
    assert b"OSV-X" in client.get("/scan/1/export/csv").data
    assert b"#1" in client.get("/history").data

def test_network_error_message(tmp_path, monkeypatch):
    from services.osv_client import OSVError
    monkeypatch.setattr(app_module, "query_batch", lambda deps: (_ for _ in ()).throw(OSVError("offline")))
    client=create_app({"TESTING":True,"DATABASE_PATH":str(tmp_path/'x.db')}).test_client()
    assert b"offline" in client.post("/scan",data={"requirements":"x==1"},follow_redirects=True).data
