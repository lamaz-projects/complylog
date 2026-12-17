"""Day 7 + 9 - FastAPI backend.

Run from the project root:  uvicorn backend.main:app --reload --port 8000
Docs at http://localhost:8000/docs
"""
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from pipeline import run_pipeline, vault

MAX_LINES = 2000

app = FastAPI(title="ComplyLog API", version="0.1")
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:3000", "http://localhost:8501"],
                   allow_methods=["*"], allow_headers=["*"])

AUDIT_DB = Path(__file__).resolve().parent.parent / "data" / "audit.db"
AUDIT_DB.parent.mkdir(exist_ok=True)
audit = sqlite3.connect(AUDIT_DB, check_same_thread=False)
audit.execute("CREATE TABLE IF NOT EXISTS audit (ts TEXT, action TEXT, session_id TEXT, detail TEXT)")


def log_audit(action, session_id, detail=""):
    audit.execute("INSERT INTO audit VALUES (?,?,?,?)",
                  (datetime.now(timezone.utc).isoformat(), action, session_id, detail))
    audit.commit()


class LogBatch(BaseModel):
    logs: list[str] = Field(..., min_length=1)


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/logs/analyze")
def analyze_logs(batch: LogBatch):
    if len(batch.logs) > MAX_LINES:
        raise HTTPException(413, f"Too many lines (max {MAX_LINES}). Split the batch.")
    try:
        result = run_pipeline(batch.logs)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:  # LLM/network errors
        raise HTTPException(502, f"Analysis failed: {type(e).__name__}: {e}")
    m = result["metrics"]
    log_audit("analyze", result["session_id"],
              f"lines={m['lines']} pii={m['pii_total']} residual={m['residual_pii']} provider={result['provider']}")
    return result


@app.delete("/api/sessions/{session_id}")
def purge_session(session_id: str):
    n = vault.purge(session_id)
    log_audit("purge", session_id, f"deleted={n}")
    return {"session_id": session_id, "deleted_mappings": n}


@app.get("/api/audit")
def get_audit(limit: int = 50):
    rows = audit.execute("SELECT * FROM audit ORDER BY ts DESC LIMIT ?", (limit,)).fetchall()
    return [dict(zip(["ts", "action", "session_id", "detail"], r)) for r in rows]
