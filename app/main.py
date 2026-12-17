from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import os
import sqlite3
import time
from typing import Literal

from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parent
WINDOW = 300
THRESHOLD = 5


class Event(BaseModel):
    source: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9.:_-]+$")
    username: str = Field(min_length=1, max_length=128)
    outcome: Literal["success", "failure"]


def create_app(database: str | None = None) -> FastAPI:
    path = database or os.getenv("SIEM_DB", "siem.sqlite3")
    api = FastAPI(title="Mini SIEM", version="0.1.0")

    def connect():
        db = sqlite3.connect(path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    with closing(connect()) as db, db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY, source TEXT NOT NULL,
                username TEXT NOT NULL, outcome TEXT NOT NULL,
                received_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS event_detection
                ON events(source, outcome, received_at);
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY, source TEXT NOT NULL,
                rule TEXT NOT NULL, severity TEXT NOT NULL,
                failures INTEGER NOT NULL, created_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS alert_source
                ON alerts(source, created_at);
        """)

    def ingest(event: Event):
        now = time.time()
        with closing(connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                "INSERT INTO events(source,username,outcome,received_at) VALUES(?,?,?,?)",
                (event.source, event.username, event.outcome, now),
            )
            created = False
            if event.outcome == "failure":
                count = db.execute(
                    "SELECT COUNT(*) FROM events WHERE source=? AND outcome='failure' AND received_at>=?",
                    (event.source, now - WINDOW),
                ).fetchone()[0]
                recent = db.execute(
                    "SELECT 1 FROM alerts WHERE source=? AND created_at>=? LIMIT 1",
                    (event.source, now - WINDOW),
                ).fetchone()
                if count >= THRESHOLD and recent is None:
                    db.execute(
                        "INSERT INTO alerts(source,rule,severity,failures,created_at) VALUES(?,?,?,?,?)",
                        (event.source, "Repeated failed logins", "high", count, now),
                    )
                    created = True
            return {"id": cursor.lastrowid, "alert_created": created}

    def history(table: Literal["events", "alerts"], timestamp: str):
        # Only fixed internal table/column names are used here.
        with closing(connect()) as db:
            rows = db.execute(f"SELECT * FROM {table} ORDER BY id DESC LIMIT 100").fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item[timestamp] = datetime.fromtimestamp(item[timestamp], timezone.utc).isoformat()
                result.append(item)
            return result

    @api.get("/", include_in_schema=False)
    def dashboard():
        return FileResponse(ROOT / "index.html")

    @api.post("/api/events", status_code=201)
    def add_event(event: Event):
        return ingest(event)

    @api.get("/api/events")
    def list_events():
        return history("events", "received_at")

    @api.get("/api/alerts")
    def list_alerts():
        return history("alerts", "created_at")

    @api.post("/api/demo")
    def demo():
        for i in range(5):
            ingest(Event(source="192.0.2.10", username=f"demo-user-{i}", outcome="failure"))
        ingest(Event(source="192.0.2.20", username="demo-user", outcome="success"))
        return {"generated": 6}

    return api


app = create_app()
