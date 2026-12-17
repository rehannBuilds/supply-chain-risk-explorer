import json, sqlite3
from typing import Any

def connect(path: str) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    return db

def initialize(path: str) -> None:
    with connect(path) as db:
        db.execute("CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY, created_at TEXT NOT NULL, dependency_count INTEGER NOT NULL, vulnerable_count INTEGER NOT NULL, finding_count INTEGER NOT NULL, dependencies_json TEXT NOT NULL, findings_json TEXT NOT NULL, issues_json TEXT NOT NULL)")

def save_scan(path: str, scan: dict[str, Any]) -> int:
    with connect(path) as db:
        cur = db.execute("INSERT INTO scans (created_at,dependency_count,vulnerable_count,finding_count,dependencies_json,findings_json,issues_json) VALUES (?,?,?,?,?,?,?)", (scan["created_at"], scan["dependency_count"], scan["vulnerable_count"], scan["finding_count"], json.dumps(scan["dependencies"]), json.dumps(scan["findings"]), json.dumps(scan["issues"])))
        return cur.lastrowid

def get_scan(path: str, scan_id: int):
    with connect(path) as db: row = db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row: return None
    result = dict(row)
    for key in ("dependencies", "findings", "issues"):
        result[key] = json.loads(result.pop(key + "_json"))
    return result

def list_scans(path: str):
    with connect(path) as db: return [dict(r) for r in db.execute("SELECT id,created_at,dependency_count,vulnerable_count,finding_count FROM scans ORDER BY id DESC")]
