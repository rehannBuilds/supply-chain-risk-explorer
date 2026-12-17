# Supply Chain Risk Explorer

An independent, educational Flask-based tool for identifying known security vulnerabilities in Python project dependencies using the [OSV (Open Source Vulnerabilities) API](https://osv.dev/).

> This is an independent project and is not an official implementation of OpenSSF, BEAR, or GUAC.

## Overview

Python applications rely on third-party packages. These dependencies can contain known security vulnerabilities, creating risks for applications and their users.

Supply Chain Risk Explorer helps developers inspect pinned Python dependencies and identify publicly reported vulnerabilities.

## Features

- Upload or paste Python `requirements.txt` declarations.
- Parse exact pinned dependencies.
- Query the OSV vulnerability database.
- Display vulnerability IDs, descriptions, aliases and affected package information when available.
- Classify severity using available CVSS scores.
- Search and filter vulnerability findings.
- Maintain SQLite-based scan history.
- Export scan reports as JSON and CSV.
- Handle API errors and unsupported dependency declarations.

## Architecture

| Component | Responsibility |
|---|---|
| Flask | Web application and routing |
| Dependency Parser | Extract package names and versions |
| OSV Client | Communicate with OSV API |
| Risk Analyzer | Normalize vulnerability information and classify severity |
| SQLite | Persist scan history |
| Report Generator | Generate JSON and CSV exports |
| Pytest | Automated testing |

## Technology Stack

- Python
- Flask
- SQLite
- OSV API
- HTML, CSS and JavaScript
- Pytest

## How It Works

1. The user provides a Python requirements file.
2. The parser extracts supported package declarations.
3. The application queries OSV using package names and exact versions.
4. Returned vulnerability records are normalized.
5. Available CVSS scores are used for severity classification.
6. Results are displayed on the dashboard and stored in SQLite.
7. Users can export reports in JSON or CSV format.

## Supported Requirements Format

Currently supports exact pinned declarations:

```txt
Flask==3.1.0
requests==2.28.0
urllib3==1.26.5
```

Unsupported formats such as version ranges, editable installs, URLs, extras and environment markers are reported rather than guessed.

## Installation

Requires Python 3.10 or later and an internet connection for live vulnerability scans.

### 1. Clone the repository

```bash
git clone https://github.com/rehannBuilds/supply-chain-risk-explorer.git
cd supply-chain-risk-explorer
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate it

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

macOS/Linux:

```bash
source .venv/bin/activate
```

### 4. Install dependencies

```bash
python -m pip install -r requirements.txt
```

## Running the Application

```bash
python app.py
```

Open:

http://127.0.0.1:5000

Upload a requirements file or paste dependency declarations into the dashboard to start a scan.

## Running Tests

```bash
python -m pytest -v
```

Tests use mocked OSV responses and do not require live API access.

## Severity Classification

The application uses available numeric CVSS scores:

| CVSS Score | Classification |
|---|---|
| 9.0–10.0 | Critical |
| 7.0–8.9 | High |
| 4.0–6.9 | Medium |
| Below 4.0 | Low |
| No usable score | Unknown |

Unknown does not mean safe. It means a usable CVSS score was unavailable.

## Current Limitations

- Supports exact pinned PyPI dependencies only.
- Does not resolve complete dependency trees.
- Does not assess exploitability or code reachability.
- Vulnerability coverage depends on upstream OSV records.
- Does not currently provide enterprise-grade security analysis.

## Future Improvements

- Support additional dependency file formats.
- Improve vulnerability metadata normalization.
- Add dependency tree analysis.
- Introduce vulnerability remediation recommendations.
- Improve severity and risk visualization.
- Add background scanning for larger projects.

## Disclaimer

This project is an independent educational MVP intended to explore Python development, dependency analysis and open-source software security. It should not be treated as a replacement for professional security auditing.