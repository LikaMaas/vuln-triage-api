# Vulnerability Triage API

A small REST API that collects security findings (for example from SAST or SCA scans), stores them in SQLite and ranks them by risk, so a team knows what to fix first.

## Why

Scanners produce long lists sorted by CVSS. In practice, a medium finding on an internet-facing system with a public exploit is often more urgent than a high finding on an internal test server. This API adds that context to the score.

**Priority (0–100)** = CVSS × 10 × asset criticality factor (low 0.8, medium 1.0, high 1.2), plus 10 if internet-facing, plus 15 if an exploit is available.

## Features

- REST endpoints to create, bulk import, list, filter and update findings
- Risk-based ranking instead of CVSS-only sorting
- Status workflow: open, in_progress, fixed, accepted (risk acceptance)
- Overview of open findings per severity (`/stats`)
- Input validation with Pydantic; all SQL queries are parameterized (no SQL injection)
- Automated tests with pytest, including an injection attempt

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Interactive API docs: http://127.0.0.1:8000/docs

## Example

```bash
curl -X POST http://127.0.0.1:8000/findings \
  -H "Content-Type: application/json" \
  -d '{"title": "SQL injection in login", "component": "customer-api", "cvss": 9.1,
       "asset_criticality": "high", "internet_facing": true, "exploit_available": true}'

curl http://127.0.0.1:8000/findings?status=open
curl http://127.0.0.1:8000/stats
```

## Tests

```bash
pytest -q
```

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | /health | Health check |
| POST | /findings | Create a finding |
| POST | /findings/import | Bulk import a list of findings |
| GET | /findings | List findings by priority (filters: severity, status, limit) |
| PATCH | /findings/{id} | Update status |
| GET | /stats | Open findings per severity |

## How it was built

Built with AI-assisted development (Claude). I defined the requirements and the risk logic from my experience in vulnerability management, reviewed the generated code and tests, and verified the security aspects (input validation, parameterized queries).

## Stack

Python 3, FastAPI, Pydantic, SQLite, pytest
