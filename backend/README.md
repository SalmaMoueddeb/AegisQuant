## Backend API (FastAPI)

Run from project root:

```bash
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Optional CORS (comma-separated origins):

```bash
set CORS_ORIGINS=http://localhost:5173,http://127.0.0.1:5173
```

Available endpoints:

- `GET /api/health` - health check
- `GET /api/report` - latest `outputs/sentinel_report.json` plus policy files
- `POST /api/scan` - executes `pipeline.py` for the provided source (returns full stdout at end)
- `POST /api/scan/stream` - same as scan, but streams stdout/stderr as **Server-Sent Events** (`text/event-stream`); last event is `{ "type": "done", "exit_code", "report" }` for the dashboard

`POST /api/scan` body:

```json
{
  "source": "https://github.com/example/repo"
}
```
