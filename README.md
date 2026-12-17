# Supply Chain Risk Explorer

Supply Chain Risk Explorer is an independent educational Flask MVP for checking pinned Python dependencies against publicly available vulnerability records from OSV. It is not an official OpenSSF, BEAR, or GUAC implementation.

## Problem and features

Project dependency files can contain packages with known security advisories. This tool accepts a `requirements.txt` file or pasted declarations, looks up supported exact pins, and presents the returned records with a transparent severity classification. It includes searchable findings, severity filters, scan history, and JSON/CSV exports.

Supported declaration syntax is intentionally conservative: `package==version`, optionally surrounded by whitespace and followed by a comment. Blank lines and comments are ignored. Editable installs, ranges, extras, URLs, markers, and unpinned packages are reported as unsupported rather than guessed.

## Architecture

- `app.py`: Flask routes, input limits, and request coordination.
- `services/dependency_parser.py`: conservative requirements parser.
- `services/osv_client.py`: timed OSV batch client and response validation.
- `services/risk_analyzer.py`: result normalization and explicit CVSS classification.
- `services/report_generator.py`: JSON and CSV serialization.
- `database/models.py`: SQLite schema and persistence.
- `templates/`, `static/`: server-rendered UI and small vanilla JavaScript enhancements.
- `tests/`: offline pytest coverage using mocked OSV responses at the application boundary.

## OSV integration and risk classification

For each dependency, the app sends a PyPI package name and exact version in one POST to `https://api.osv.dev/v1/querybatch`. Requests have a 12-second timeout. API/network errors and rate limiting are reported without exposing tracebacks. OSV vulnerability IDs, summaries, details, aliases, affected data, and references are displayed as returned. Missing fields read “Not available.”

The severity badge is the application's own classification. It uses the highest valid numeric CVSS score in the OSV `severity` field: Critical at 9.0+, High at 7.0+, Medium at 4.0+, Low below 4.0, and Unknown when no usable score exists. It does not infer scores from labels or invent severity.

## Installation

Requires Python 3.10 or later and network access for real scans.

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On macOS/Linux, activate with `source .venv/bin/activate`.

## Run

```powershell
python app.py
```

Open `http://127.0.0.1:5000`. Paste declarations, upload a `.txt` file, or load the provided sample. The sample versions are real dependency pins, but no sample vulnerability findings are embedded; findings appear only when OSV returns them. Scan metadata and normalized findings are stored in `scre.db` next to the app by default. Set `DATABASE_PATH` to choose another SQLite file. Uploaded source files are not stored.

## Tests

```powershell
pytest -q
```

Tests use mocked lookup results and do not call the live OSV service.

## Limitations and future work

This MVP handles only exact pinned PyPI requirements and does not resolve dependency trees, evaluate environment markers, identify reachability, or calculate exploitability. OSV results depend on upstream coverage and availability. SQLite currently retains scan results indefinitely, so deployments should define a retention policy. Useful next steps include lockfile formats, background scans for large inputs, scan deletion/retention controls, pagination, and richer provenance for severity sources.

This is an independent educational project and does not claim affiliation with or implementation of OpenSSF, BEAR, or GUAC.
