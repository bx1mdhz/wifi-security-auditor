#!/usr/bin/env python3
"""Tiny SQLite store for Wi-Fi audit history."""
import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "wifi_auditor.db"


def get_db(path=None):
    db_path = Path(path) if path else DB_PATH
    conn = sqlite3.connect(db_path)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS audits (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               ssid TEXT, score INTEGER,
               created_at TEXT, result_json TEXT)"""
    )
    conn.commit()
    return conn


def save_audit(audit, path=None):
    conn = get_db(path)
    cur = conn.execute(
        "INSERT INTO audits (ssid, score, created_at, result_json)"
        " VALUES (?, ?, ?, ?)",
        (audit.ssid, audit.score, audit.created_at,
         json.dumps(audit.to_dict())),
    )
    audit_id = cur.lastrowid
    conn.commit()
    conn.close()
    return audit_id


def list_audits(limit=20, path=None):
    conn = get_db(path)
    rows = conn.execute(
        "SELECT id, ssid, score, created_at FROM audits"
        " ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [{"id": r[0], "ssid": r[1], "score": r[2],
             "created_at": r[3]} for r in rows]


def get_audit(audit_id, path=None):
    conn = get_db(path)
    row = conn.execute(
        "SELECT id, ssid, score, created_at, result_json"
        " FROM audits WHERE id = ?", (audit_id,)).fetchone()
    conn.close()
    if not row:
        return None
    result = json.loads(row[4])
    result["id"] = row[0]
    return result
