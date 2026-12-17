from datetime import datetime, timezone
from pathlib import Path
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, Response, abort
from config import BASE_DIR, DATABASE_PATH, MAX_CONTENT_LENGTH
from database.models import initialize, save_scan, get_scan, list_scans
from services.dependency_parser import parse_requirements
from services.osv_client import query_batch, OSVError
from services.report_generator import json_report, csv_report

def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(SECRET_KEY="dev-change-me", DATABASE_PATH=DATABASE_PATH, MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH)
    if test_config: app.config.update(test_config)
    initialize(app.config["DATABASE_PATH"])

    @app.get("/")
    def index(): return render_template("index.html")

    @app.post("/scan")
    def scan():
        text = request.form.get("requirements", "")
        uploaded = request.files.get("file")
        if uploaded and uploaded.filename:
            if not uploaded.filename.lower().endswith(".txt"):
                flash("Upload a .txt requirements file.", "error"); return redirect(url_for("index"))
            text = uploaded.read(MAX_CONTENT_LENGTH + 1).decode("utf-8", errors="replace")
        if request.form.get("sample") == "1":
            text = (BASE_DIR / "sample_data" / "requirements.txt").read_text(encoding="utf-8")
        if len(text.encode("utf-8")) > MAX_CONTENT_LENGTH:
            flash("Input is too large (1 MB maximum).", "error"); return redirect(url_for("index"))
        dependencies, issues = parse_requirements(text)
        if not dependencies:
            flash("No supported pinned dependencies found.", "error"); return redirect(url_for("index"))
        try: findings = query_batch(dependencies)
        except OSVError as exc:
            flash(str(exc), "error"); return redirect(url_for("index"))
        vulnerable = {f["package"].lower() for f in findings}
        severity = {name: sum(1 for f in findings if f["severity"] == name) for name in ["Critical", "High", "Medium", "Low", "Unknown"]}
        result = {"created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "dependencies": dependencies, "issues": issues, "findings": findings, "dependency_count": len(dependencies), "vulnerable_count": len(vulnerable), "finding_count": len(findings), "severity": severity}
        result["id"] = save_scan(app.config["DATABASE_PATH"], result)
        return redirect(url_for("detail", scan_id=result["id"]))

    @app.get("/history")
    def history(): return render_template("scan_history.html", scans=list_scans(app.config["DATABASE_PATH"]))

    @app.get("/scan/<int:scan_id>")
    def detail(scan_id):
        result = get_scan(app.config["DATABASE_PATH"], scan_id)
        if not result: abort(404)
        result["severity"] = {name: sum(1 for f in result["findings"] if f["severity"] == name) for name in ["Critical", "High", "Medium", "Low", "Unknown"]}
        return render_template("dashboard.html", scan=result)

    @app.get("/scan/<int:scan_id>/export/<fmt>")
    def export(scan_id, fmt):
        result = get_scan(app.config["DATABASE_PATH"], scan_id)
        if not result: abort(404)
        if fmt == "json": return Response(json_report(result), mimetype="application/json", headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.json"})
        if fmt == "csv": return Response(csv_report(result), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=scan-{scan_id}.csv"})
        abort(404)

    @app.errorhandler(413)
    def too_large(_): return "Request too large (1 MB maximum).", 413
    return app

app = create_app()
if __name__ == "__main__": app.run(debug=False)
