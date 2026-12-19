"""Local SQLite history. Each run retains its own evidence and thresholds."""

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from .models import Config, Event, Finding, Report

DEFAULT_DB = Path("data/shield.db")

_SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    skipped INTEGER NOT NULL,
    config TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    run_id INTEGER NOT NULL REFERENCES runs(id),
    position INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL,
    username TEXT NOT NULL,
    success INTEGER NOT NULL,
    method TEXT NOT NULL,
    PRIMARY KEY (run_id, position)
);
CREATE TABLE IF NOT EXISTS findings (
    run_id INTEGER NOT NULL,
    position INTEGER NOT NULL,
    event_position INTEGER NOT NULL,
    kind TEXT NOT NULL,
    score INTEGER NOT NULL,
    count INTEGER NOT NULL,
    detail TEXT NOT NULL,
    PRIMARY KEY (run_id, position),
    FOREIGN KEY (run_id, event_position) REFERENCES events(run_id, position)
);
"""


def save_run(path: Path, name: str, report: Report) -> int:
    """Append one complete report atomically and return its run ID."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.exists():
        path.touch(mode=0o600)
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript(_SCHEMA)
        run_id = db.execute(
            "INSERT INTO runs (name, skipped, config) VALUES (?, ?, ?)",
            (name, report.skipped, json.dumps(asdict(report.config))),
        ).lastrowid
        db.executemany(
            "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                (
                    run_id,
                    i,
                    e.timestamp.isoformat(),
                    e.host,
                    e.source,
                    e.username,
                    e.success,
                    e.method,
                )
                for i, e in enumerate(report.events)
            ),
        )
        # Identical log lines can represent separate attempts in the same second.
        positions = {id(e): i for i, e in enumerate(report.events)}
        for i, f in enumerate(report.findings):
            pos = positions.get(id(f.event))
            if pos is None:
                pos = report.events.index(f.event)
            db.execute(
                "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, i, pos, f.kind, f.score, f.count, f.detail),
            )
        return run_id


def list_runs(path: Path) -> list[tuple[int, str]]:
    """Return newest runs first without creating a missing database."""
    if not path.exists() or not path.stat().st_size:
        return []
    with closing(sqlite3.connect(path)) as db:
        return db.execute("SELECT id, name FROM runs ORDER BY id DESC").fetchall()


def load_run(path: Path, run_id: int) -> Report:
    """Reconstruct a saved report without recomputing its findings."""
    if not path.exists() or not path.stat().st_size:
        raise KeyError(run_id)
    with closing(sqlite3.connect(path)) as db:
        row = db.execute("SELECT skipped, config FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise KeyError(run_id)
        events = [
            Event(datetime.fromisoformat(ts), host, source, user, bool(ok), method)
            for ts, host, source, user, ok, method in db.execute(
                "SELECT timestamp, host, source, username, success, method "
                "FROM events WHERE run_id = ? ORDER BY position",
                (run_id,),
            )
        ]
        findings = [
            Finding(events[pos], kind, score, count, detail)
            for pos, kind, score, count, detail in db.execute(
                "SELECT event_position, kind, score, count, detail "
                "FROM findings WHERE run_id = ? ORDER BY position",
                (run_id,),
            )
        ]
        return Report(events, findings, row[0], Config(**json.loads(row[1])))
