# db/database.py
import json
import sqlite3
from datetime import datetime

DB = "scans.db"


def conn():
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    return c


def init():
    with conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS findings(
            id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER,
            owasp_id TEXT, title TEXT, severity TEXT, endpoint TEXT,
            description TEXT, evidence TEXT, ai_explanation TEXT);
        """)


def save_scan(target, findings) -> int:
    with conn() as c:
        cur = c.execute("INSERT INTO scans(target, created_at) VALUES (?,?)",
                        (target, datetime.now().strftime("%Y-%m-%d %H:%M")))
        sid = cur.lastrowid
        for f in findings:
            c.execute("INSERT INTO findings(scan_id,owasp_id,title,severity,endpoint,"
                      "description,evidence,ai_explanation) VALUES (?,?,?,?,?,?,?,?)",
                      (sid, f.owasp_id, f.title, f.severity, f.endpoint, f.description,
                       json.dumps(f.evidence, ensure_ascii=False), f.ai_explanation))
        return sid


def list_scans():
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM scans ORDER BY id DESC")]


def get_findings(scan_id):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM findings WHERE scan_id=?", (scan_id,))]
