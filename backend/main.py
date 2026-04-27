from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field


ROOT_DIR = Path(__file__).resolve().parents[1]
PIPELINE_PATH = ROOT_DIR / "pipeline.py"
REPORT_PATH = ROOT_DIR / "outputs" / "sentinel_report.json"
POLICIES_DIR = ROOT_DIR / "outputs" / "policies"

app = FastAPI(title="Aegis Quant API", version="1.0.0")


@app.get("/", include_in_schema=False)
def root() -> RedirectResponse:
    """Browser default; API lives under /api and interactive docs at /docs."""
    return RedirectResponse(url="/docs")


_default_origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
]
_cors_env = os.getenv("CORS_ORIGINS", "").strip()
_cors_origins = [origin.strip() for origin in _cors_env.split(",") if origin.strip()] or _default_origins

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    source: str = Field(..., min_length=1)
    human_feedback: list[dict] = Field(default_factory=list)


def _read_report() -> dict[str, Any]:
    if not REPORT_PATH.exists():
        return {
            "timestamp": "",
            "source": "",
            "scanned_files": 0,
            "total_findings": 0,
            "findings": [],
        }
    with REPORT_PATH.open("r", encoding="utf-8") as report_file:
        return json.load(report_file)


def _list_policies() -> list[str]:
    if not POLICIES_DIR.exists():
        return []
    return sorted(
        [p.name for p in POLICIES_DIR.glob("*.yaml") if p.is_file()],
        key=str.lower,
    )


@app.get("/api/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/api/report")
def get_report() -> dict[str, Any]:
    report = _read_report()
    report["policy_files"] = _list_policies()
    return report


@app.post("/api/scan")
def run_scan(payload: ScanRequest) -> dict[str, Any]:
    if not PIPELINE_PATH.exists():
        raise HTTPException(status_code=500, detail="pipeline.py not found")

    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["PYTHONUNBUFFERED"] = "1"

    command = [sys.executable, str(PIPELINE_PATH), payload.source]
    process = subprocess.run(
        command,
        cwd=str(ROOT_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )

    report = _read_report()
    report["policy_files"] = _list_policies()

    return {
        "exit_code": process.returncode,
        "source": payload.source,
        "stdout": process.stdout,
        "stderr": process.stderr,
        "report": report,
    }


@app.post("/api/scan/stream")
async def run_scan_stream(payload: ScanRequest) -> StreamingResponse:
    """Stream pipeline stdout/stderr as Server-Sent Events; final event includes report JSON.

    Uses subprocess.Popen + reader threads instead of asyncio subprocesses because
    uvicorn on Windows uses a SelectorEventLoop which does not support subprocess I/O
    (asyncio.create_subprocess_exec raises NotImplementedError on that loop).
    Lines are forwarded to the async generator via an asyncio.Queue using
    loop.call_soon_threadsafe, which is safe across threads.
    """
    if not PIPELINE_PATH.exists():
        raise HTTPException(status_code=500, detail="pipeline.py not found")

    async def event_gen() -> Any:
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        env["PYTHONUNBUFFERED"] = "1"

        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[tuple[str, object]] = asyncio.Queue()

        def _read_stream(stream: Any, name: str) -> None:
            """Read lines from *stream* in a worker thread and post them to the queue."""
            try:
                for raw in stream:
                    line = raw.rstrip("\r\n") if isinstance(raw, str) else raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    data = json.dumps({"type": "log", "stream": name, "line": line})
                    loop.call_soon_threadsafe(queue.put_nowait, ("line", data))
            finally:
                loop.call_soon_threadsafe(queue.put_nowait, ("eof", name))

        def _run_proc() -> None:
            """Launch the pipeline subprocess and coordinate reader threads."""
            try:
                # Persist analyst feedback so pipeline.py can incorporate it as context
                feedback_path = ROOT_DIR / "outputs" / "human_feedback.json"
                feedback_path.parent.mkdir(parents=True, exist_ok=True)
                if payload.human_feedback:
                    with feedback_path.open("w", encoding="utf-8") as _fb:
                        json.dump(payload.human_feedback, _fb, indent=2, ensure_ascii=False)
                else:
                    feedback_path.unlink(missing_ok=True)

                proc = subprocess.Popen(
                    [sys.executable, str(PIPELINE_PATH), payload.source],
                    cwd=str(ROOT_DIR),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    env=env,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                )
                t_out = threading.Thread(target=_read_stream, args=(proc.stdout, "stdout"), daemon=True)
                t_err = threading.Thread(target=_read_stream, args=(proc.stderr, "stderr"), daemon=True)
                t_out.start()
                t_err.start()
                t_out.join()
                t_err.join()
                proc.wait()
                loop.call_soon_threadsafe(queue.put_nowait, ("exit", proc.returncode))
            except Exception as exc:  # noqa: BLE001
                loop.call_soon_threadsafe(queue.put_nowait, ("error", str(exc)))

        # Launch the blocking work in a thread-pool thread so we don't block the event loop.
        threading.Thread(target=_run_proc, daemon=True).start()

        exit_code: int = -1
        try:
            while True:
                kind, value = await queue.get()
                if kind == "line":
                    yield f"data: {value}\n\n"
                elif kind == "eof":
                    pass  # reader thread finished; "exit" arrives after both threads join
                elif kind == "exit":
                    exit_code = int(value)  # type: ignore[arg-type]
                    break
                elif kind == "error":
                    err_payload = json.dumps({"type": "error", "message": value}, ensure_ascii=False)
                    yield f"data: {err_payload}\n\n"
                    return

            report = _read_report()
            report["policy_files"] = _list_policies()
            done_payload = json.dumps(
                {"type": "done", "exit_code": exit_code, "report": report},
                ensure_ascii=False,
            )
            yield f"data: {done_payload}\n\n"
        except Exception as exc:  # noqa: BLE001
            err_payload = json.dumps({"type": "error", "message": str(exc)}, ensure_ascii=False)
            yield f"data: {err_payload}\n\n"

    return StreamingResponse(event_gen(), media_type="text/event-stream")
