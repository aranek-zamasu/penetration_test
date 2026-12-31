"""SQLite への保存。"""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets(
  id INTEGER PRIMARY KEY, domain TEXT UNIQUE NOT NULL, token TEXT NOT NULL,
  verified_at TEXT, created_at TEXT NOT NULL, nameserver TEXT NOT NULL DEFAULT '',
  selectors TEXT NOT NULL DEFAULT '', agent_port TEXT NOT NULL DEFAULT '22',
  agent_hostkey TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  ip TEXT NOT NULL, status TEXT NOT NULL, error TEXT NOT NULL DEFAULT '',
  started_at TEXT NOT NULL, finished_at TEXT);
CREATE TABLE IF NOT EXISTS steps(
  id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  module TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  checks TEXT NOT NULL DEFAULT '[]', raw TEXT NOT NULL DEFAULT '',
  started_at TEXT, finished_at TEXT, data TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  module TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
  detail TEXT NOT NULL, remediation TEXT NOT NULL, package TEXT NOT NULL,
  version TEXT NOT NULL, cves TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cve_cache(cpe TEXT PRIMARY KEY, fetched_at TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_id);
CREATE INDEX IF NOT EXISTS idx_steps_scan ON steps(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def path():
    return Path(os.environ.get("DATA_DIR", "data")) / "scans.db"


@contextmanager
def connect():
    con = sqlite3.connect(path(), timeout=15)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    try:
        with con:
            yield con
    finally:
        con.close()


def init():
    path().parent.mkdir(parents=True, exist_ok=True)
    with connect() as con:
        con.execute("PRAGMA journal_mode=WAL")
        con.executescript(SCHEMA)
        # 以前の版で作った DB に列を追加する
        for table, column, default in (("targets", "nameserver", "''"), ("targets", "selectors", "''"),
                                       ("targets", "agent_port", "'22'"), ("targets", "agent_hostkey", "''"),
                                       ("steps", "data", "'{}'")):
            if column not in [r["name"] for r in con.execute(f"PRAGMA table_info({table})")]:
                con.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT NOT NULL DEFAULT {default}")
        # 前回の実行中にアプリが止まった場合の後始末
        con.execute("UPDATE scans SET status='failed', error='アプリの停止により中断しました', "
                    "finished_at=? WHERE status='running'", (now(),))
        con.execute("UPDATE steps SET status='cancelled' WHERE status IN ('running','pending')")


def rows(sql, *args):
    with connect() as con:
        return [dict(r) for r in con.execute(sql, args)]


def row(sql, *args):
    found = rows(sql, *args)
    return found[0] if found else None


def execute(sql, *args):
    with connect() as con:
        return con.execute(sql, args).lastrowid


def save_result(scan_id, module, status, result):
    checks = json.dumps([vars(c) for c in result.checks], ensure_ascii=False)
    with connect() as con:
        con.execute("UPDATE steps SET status=?, note=?, checks=?, raw=?, data=?, finished_at=? "
                    "WHERE scan_id=? AND module=?",
                    (status, result.incomplete, checks, result.raw[:1_000_000],
                     json.dumps(result.data, ensure_ascii=False), now(), scan_id, module))
        con.executemany(
            "INSERT INTO findings(scan_id,module,key,severity,title,detail,remediation,package,version,cves) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            [(scan_id, module, f.key, f.severity, f.title, f.detail, f.remediation, f.package,
              f.version, json.dumps(f.cves, ensure_ascii=False)) for f in result.findings])


def delete_scans(where, value):
    """実行中のものを除いて診断を削除し、件数を返す。項目と指摘も一緒に消える。"""
    with connect() as con:
        return con.execute(f"DELETE FROM scans WHERE {where}=? AND status!='running'", (value,)).rowcount
