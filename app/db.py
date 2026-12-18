"""SQLite ma'lumotlar bazasi qatlami."""
import json
import os
import sqlite3

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT,
    role TEXT NOT NULL DEFAULT 'analyst',      -- admin | analyst
    created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    filename TEXT,
    user_id INTEGER REFERENCES users(id),
    created_at TEXT DEFAULT (datetime('now','localtime')),
    flows INTEGER, alerts INTEGER, incidents INTEGER, max_risk INTEGER,
    summary_json TEXT, blocks_json TEXT,
    stored_path TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
    rule TEXT, category TEXT, severity TEXT, source TEXT,
    src_ip TEXT, dst_ip TEXT, first_seen TEXT, last_seen TEXT,
    score REAL, stage INTEGER, stage_name TEXT, tactic TEXT, technique TEXT,
    evidence TEXT, flow_count INTEGER,
    status TEXT NOT NULL DEFAULT 'new'          -- new | investigating | resolved | false_positive
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id INTEGER REFERENCES analyses(id) ON DELETE CASCADE,
    host TEXT, risk INTEGER, level TEXT, is_apt INTEGER, data_json TEXT
);
CREATE TABLE IF NOT EXISTS iocs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,                         -- ip | domain
    value TEXT NOT NULL UNIQUE,
    description TEXT,
    source TEXT,
    created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER, action TEXT, details TEXT,
    created_at TEXT DEFAULT (datetime('now','localtime'))
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS ix_alerts_analysis ON alerts(analysis_id);
"""


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(app):
    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    con = sqlite3.connect(app.config["DATABASE"])
    con.executescript(SCHEMA)
    if "stored_path" not in {r[1] for r in con.execute("PRAGMA table_info(analyses)")}:   # migratsiya
        con.execute("ALTER TABLE analyses ADD COLUMN stored_path TEXT")
    if not con.execute("SELECT 1 FROM users").fetchone():
        con.execute("INSERT INTO users(username,password_hash,full_name,role) VALUES (?,?,?,?)",
                    ("admin", generate_password_hash("Admin@2026"), "Tizim administratori", "admin"))
        con.execute("INSERT INTO users(username,password_hash,full_name,role) VALUES (?,?,?,?)",
                    ("analyst", generate_password_hash("Analyst@2026"), "SOC tahlilchisi", "analyst"))
    if not con.execute("SELECT 1 FROM iocs").fetchone():
        con.executemany("INSERT INTO iocs(type,value,description,source) VALUES (?,?,?,?)", [
            ("ip", "198.51.100.23", "APT C2 infratuzilmasi (namuna)", "Ichki TI"),
            ("domain", "cdn-update-sync.example", "Soxta yangilanish domeni, C2 kanali (namuna)", "Ichki TI"),
            ("ip", "203.0.113.200", "Ma'lum skaner manzili (namuna)", "OSINT"),
        ])
    con.commit()
    con.close()
    app.teardown_appcontext(close_db)


def audit(user_id, action, details=""):
    db = get_db()
    db.execute("INSERT INTO audit_log(user_id,action,details) VALUES (?,?,?)", (user_id, action, details))
    db.commit()


def save_analysis(name, filename, user_id, result, stored_path=None):
    db = get_db()
    s = result["summary"]
    cur = db.execute(
        "INSERT INTO analyses(name,filename,user_id,flows,alerts,incidents,max_risk,summary_json,blocks_json,"
        "stored_path) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (name, filename, user_id, s["flows"], len(result["alerts"]), len(result["incidents"]),
         max([i["risk"] for i in result["incidents"]], default=0),
         json.dumps(s, ensure_ascii=False), json.dumps(result["blocks"], ensure_ascii=False), stored_path))
    aid = cur.lastrowid
    db.executemany(
        "INSERT INTO alerts(analysis_id,rule,category,severity,source,src_ip,dst_ip,first_seen,last_seen,score,"
        "stage,stage_name,tactic,technique,evidence,flow_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(aid, a["rule"], a["category"], a["severity"], a["source"], a["src_ip"], str(a["dst_ip"]),
          a["first_seen"], a["last_seen"], a["score"], a["stage"], a["stage_name"], a["tactic"],
          a["technique"], a["evidence"], a["flow_count"]) for a in result["alerts"]])
    db.executemany(
        "INSERT INTO incidents(analysis_id,host,risk,level,is_apt,data_json) VALUES (?,?,?,?,?,?)",
        [(aid, i["host"], i["risk"], i["level"], int(i["is_apt"]), json.dumps(i, ensure_ascii=False))
         for i in result["incidents"]])
    db.commit()
    return aid
