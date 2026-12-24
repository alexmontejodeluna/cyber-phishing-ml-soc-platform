"""Append-only SHA-256 hash-chained SQLite SOC audit ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _compute_hash(prev_hash: str, event_type: str, target_id: str, verdict: str, payload_json: str, created_at: str) -> str:
    raw = f"{prev_hash}|{event_type}|{target_id}|{verdict}|{payload_json}|{created_at}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def init_ledger(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE soc_governance_events (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                verdict TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            )
            """
        )
        conn.commit()


def append_event(db_path: Path, event_type: str, target_id: str, verdict: str, payload: dict[str, Any]) -> str:
    payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)
    created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with sqlite3.connect(db_path) as conn:
        row = conn.execute("SELECT row_hash FROM soc_governance_events ORDER BY seq_id DESC LIMIT 1").fetchone()
        prev_hash = str(row[0]) if row else "GENESIS_SOC_0000"
        row_hash = _compute_hash(prev_hash, event_type, target_id, verdict, payload_json, created_at)
        conn.execute(
            """
            INSERT INTO soc_governance_events (event_type, target_id, verdict, payload_json, created_at, prev_hash, row_hash)
            VALUES (?,?,?,?,?,?,?)
            """,
            (event_type, target_id, verdict, payload_json, created_at, prev_hash, row_hash),
        )
        conn.commit()
    return row_hash


def verify_chain(db_path: Path) -> dict[str, Any]:
    if not db_path.exists():
        return {"valid": False, "rows_checked": 0, "error": "ledger file missing"}
    expected_prev = "GENESIS_SOC_0000"
    checked = 0
    head_hash = expected_prev
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT seq_id, event_type, target_id, verdict, payload_json, created_at, prev_hash, row_hash FROM soc_governance_events ORDER BY seq_id"
        ).fetchall()
    for seq_id, ev_type, target_id, verdict, payload_json, created_at, prev_hash, row_hash in rows:
        recomputed = _compute_hash(prev_hash, ev_type, target_id, verdict, payload_json, created_at)
        if prev_hash != expected_prev or row_hash != recomputed:
            return {"valid": False, "rows_checked": checked, "broken_seq_id": int(seq_id)}
        expected_prev = row_hash
        head_hash = row_hash
        checked += 1
    return {"valid": True, "rows_checked": checked, "head_hash": head_hash}
