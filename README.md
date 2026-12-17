# Mini SIEM

An AI-assisted educational security monitoring prototype. It ingests structured synthetic authentication logs, stores them in SQLite, and detects repeated failed logins. Built to explore defensive security analytics, not to replace a production SIEM.

## Features

- FastAPI JSON ingestion and interactive OpenAPI documentation
- SQLite persistence and recent event history
- Detection rule: five failed logins from the same source within five minutes
- Deduplicated alerts per rolling detection episode
- Browser dashboard and synthetic demonstration data
- Automated tests for thresholds, isolation and validation

## Run locally

Python 3.11+ is recommended.

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 and click **Generate demo events**. API docs: http://127.0.0.1:8000/docs.

```bash
python -m pytest -q
```

## Architecture

```mermaid
flowchart LR
  E[Synthetic log producer] --> A[FastAPI ingestion]
  A --> D[(SQLite events)]
  A --> R[Detection rule]
  R --> L[(Alerts)]
  D --> U[Local dashboard]
  L --> U
```

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| POST | /api/events | Ingest one validated event |
| GET | /api/events | Recent event history |
| GET | /api/alerts | Recent alerts |
| POST | /api/demo | Generate synthetic events |

Example event: `{"source":"192.0.2.10","username":"demo-user","outcome":"failure"}`.

## Scope and limitations

This is a local-only lab with no authentication on its ingestion endpoint. Use synthetic data, bind to loopback, and do not expose it publicly or collect real credentials. The rule is intentionally simple and can produce false positives or miss distributed attacks. No production claims are made.

Next steps: API authentication, rate limiting, multi-rule detection, retention, event-source verification, PostgreSQL and a richer frontend. The initial implementation was generated with AI assistance; review and extend it before presenting it in interviews.
