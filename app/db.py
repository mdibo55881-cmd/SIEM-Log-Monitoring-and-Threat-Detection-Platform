"""SQLite storage for normalized events and alerts."""
import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from . import config, parsers

EVENT_FIELDS = ("ts", "host", "source", "event_type", "user", "src_ip", "message", "raw")
ALERT_FIELDS = ("ts", "rule_id", "title", "severity", "host", "user", "src_ip", "description", "evidence")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, host TEXT, source TEXT,
  event_type TEXT, user TEXT, src_ip TEXT, message TEXT, raw TEXT);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, rule_id TEXT, title TEXT, severity TEXT,
  host TEXT, user TEXT, src_ip TEXT, description TEXT, evidence TEXT);
"""


class Database:
    def __init__(self, path=None):
        self.conn = sqlite3.connect(path or config.DB_PATH, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.executescript(SCHEMA)

    def _insert(self, table, fields, row):
        sql = f"INSERT INTO {table}({','.join(fields)}) VALUES({','.join('?' * len(fields))})"
        with self.lock, self.conn:
            return self.conn.execute(sql, [row.get(f) for f in fields]).lastrowid

    def add_event(self, event):
        return self._insert("events", EVENT_FIELDS, event)

    def add_alert(self, alert):
        row = dict(alert, evidence=json.dumps(alert.get("evidence", [])))
        return self._insert("alerts", ALERT_FIELDS, row)

    def _query(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.conn.execute(sql, args).fetchall()]

    def events(self, limit=100):
        rows = self._query("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:  # computed on read, so renaming a rule also updates old events
            r["reason"] = parsers.firewall_reason(r["raw"])
        return rows

    def alerts(self, limit=100, after_id=0):
        rows = self._query("SELECT * FROM alerts WHERE id > ? ORDER BY id DESC LIMIT ?", (after_id, limit))
        for r in rows:
            r["evidence"] = json.loads(r["evidence"] or "[]")
        return rows

    def purge(self, days):
        """Delete events older than `days` days. Alerts are kept as evidence. Returns rows deleted."""
        if days <= 0:
            return 0
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
        with self.lock, self.conn:
            return self.conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,)).rowcount

    def stats(self, minutes=1440):
        since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="seconds")
        return {
            "total_events": self._query("SELECT COUNT(*) n FROM events")[0]["n"],
            "total_alerts": self._query("SELECT COUNT(*) n FROM alerts")[0]["n"],
            "by_severity": {r["severity"]: r["n"] for r in self._query(
                "SELECT severity, COUNT(*) n FROM alerts GROUP BY severity")},
            "per_minute": self._query(
                "SELECT substr(ts,1,16) minute, COUNT(*) n FROM events WHERE ts >= ? "
                "GROUP BY minute ORDER BY minute", (since,)),
            "top_ips": self._query(
                "SELECT src_ip, COUNT(*) n FROM events WHERE src_ip IS NOT NULL "
                "GROUP BY src_ip ORDER BY n DESC LIMIT 5"),
        }
