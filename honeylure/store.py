"""SQLite store for captured events + IP enrichment cache.

Ingestion is incremental and rotation-safe: progress is tracked per file
*inode* + byte offset, so a file renamed from events.jsonl to events.jsonl.1
is not re-read, and each event's UUID is UNIQUE as a second safety net.
"""

from __future__ import annotations

import glob
import json
import os
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id          TEXT PRIMARY KEY,
    ts          TEXT NOT NULL,
    sensor      TEXT,
    event       TEXT,
    src_ip      TEXT,
    method      TEXT,
    path        TEXT,
    query       TEXT,
    target      TEXT,
    user_agent  TEXT,
    trap        TEXT,
    status      INTEGER,
    tags        TEXT,          -- JSON array
    username    TEXT,
    password    TEXT,
    body        TEXT,
    body_sha256 TEXT,
    raw         TEXT           -- full original JSON record
);
CREATE INDEX IF NOT EXISTS ix_events_ts   ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_ip   ON events(src_ip);
CREATE INDEX IF NOT EXISTS ix_events_path ON events(path);

CREATE TABLE IF NOT EXISTS event_tags (
    event_id TEXT NOT NULL REFERENCES events(id),
    tag      TEXT NOT NULL,
    PRIMARY KEY (event_id, tag)
);
CREATE INDEX IF NOT EXISTS ix_tags_tag ON event_tags(tag);

CREATE TABLE IF NOT EXISTS ip_info (
    ip           TEXT PRIMARY KEY,
    country      TEXT,
    country_code TEXT,
    city         TEXT,
    lat          REAL,
    lon          REAL,
    asn          INTEGER,
    as_org       TEXT,
    isp          TEXT,
    source       TEXT,
    looked_up    TEXT DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE IF NOT EXISTS ingest_state (
    inode  INTEGER PRIMARY KEY,
    offset INTEGER NOT NULL
);
"""


def connect(db_path: str) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def _row(rec: dict) -> tuple:
    creds = rec.get("credentials") or {}
    return (
        rec["id"], rec["ts"], rec.get("sensor"), rec.get("event"), rec.get("src_ip"),
        rec.get("method"), rec.get("path"), rec.get("query"), rec.get("target"),
        rec.get("user_agent"), rec.get("trap"), rec.get("status"),
        json.dumps(rec.get("tags", [])), creds.get("username"), creds.get("password"),
        rec.get("body"), rec.get("body_sha256"),
        json.dumps(rec, ensure_ascii=False, separators=(",", ":")),
    )


def ingest(conn: sqlite3.Connection, log_dir: str) -> int:
    """Load new lines from events.jsonl* into SQLite. Returns rows inserted."""
    files = sorted(glob.glob(os.path.join(log_dir, "events.jsonl*")),
                   key=lambda p: os.stat(p).st_mtime)
    inserted = 0
    for path in files:
        st = os.stat(path)
        row = conn.execute("SELECT offset FROM ingest_state WHERE inode=?", (st.st_ino,)).fetchone()
        offset = row["offset"] if row else 0
        if offset > st.st_size:        # inode reused / truncated -> start over
            offset = 0
        if offset == st.st_size:
            continue
        batch = []
        with open(path, "rb") as fh:
            fh.seek(offset)
            for raw in fh:
                if not raw.endswith(b"\n"):     # partial line still being written
                    break
                offset += len(raw)
                try:
                    rec = json.loads(raw)
                    if isinstance(rec, dict) and "id" in rec and "ts" in rec:
                        batch.append(rec)
                except ValueError:
                    continue
        for rec in batch:
            cur = conn.execute(
                "INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", _row(rec))
            if cur.rowcount:
                inserted += 1
                conn.executemany("INSERT OR IGNORE INTO event_tags VALUES (?,?)",
                                 [(rec["id"], t) for t in rec.get("tags", [])])
        conn.execute("INSERT OR REPLACE INTO ingest_state VALUES (?,?)", (st.st_ino, offset))
        conn.commit()
    return inserted
