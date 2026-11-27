"""SQLite persistence for host samples, alerts, traps and DNS cache."""

import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS host_samples (
    ts REAL, ip TEXT, mac TEXT, name TEXT,
    rx_mbps REAL, tx_mbps REAL, conns INTEGER, app TEXT
);
CREATE INDEX IF NOT EXISTS idx_host_samples_ip_ts
    ON host_samples(ip, ts);
CREATE TABLE IF NOT EXISTS interface_samples (
    ts REAL, idx INTEGER, name TEXT, rx_mbps REAL, tx_mbps REAL
);
CREATE INDEX IF NOT EXISTS idx_interface_samples_idx_ts
    ON interface_samples(idx, ts);
CREATE TABLE IF NOT EXISTS alerts (
    ts REAL, severity TEXT, ip TEXT, name TEXT, reason TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE TABLE IF NOT EXISTS traps (
    ts REAL, src TEXT, oid TEXT, message TEXT, varbinds TEXT
);
CREATE INDEX IF NOT EXISTS idx_traps_ts ON traps(ts);
CREATE TABLE IF NOT EXISTS dns_cache (
    ip TEXT PRIMARY KEY, name TEXT, ts REAL
);
"""


class Store:
    def __init__(self, path="data/monitor.db", retention_hours=24):
        folder = os.path.dirname(os.path.abspath(path))
        os.makedirs(folder, exist_ok=True)
        self.path = path
        self.retention = max(1, int(retention_hours)) * 3600
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(path, check_same_thread=False, timeout=10)
        with self._lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(SCHEMA)
            self.conn.commit()
        self._last_prune = 0

    def _execute(self, sql, params=()):
        with self._lock:
            self.conn.execute(sql, params)
            self.conn.commit()

    def add_host_samples(self, samples):
        if not samples:
            return
        rows = [
            (
                s.get("ts", time.time()),
                s.get("ip"),
                s.get("mac"),
                s.get("name"),
                s.get("rx_mbps"),
                s.get("tx_mbps"),
                s.get("conns"),
                s.get("app"),
            )
            for s in samples
        ]
        with self._lock:
            self.conn.executemany(
                "INSERT INTO host_samples"
                " (ts, ip, mac, name, rx_mbps, tx_mbps, conns, app)"
                " VALUES (?,?,?,?,?,?,?,?)",
                rows,
            )
            self.conn.commit()

    def add_interface_samples(self, samples):
        if not samples:
            return
        rows = [
            (
                s.get("ts", time.time()),
                s.get("idx"),
                s.get("name"),
                s.get("rx_mbps"),
                s.get("tx_mbps"),
            )
            for s in samples
        ]
        with self._lock:
            self.conn.executemany(
                "INSERT INTO interface_samples"
                " (ts, idx, name, rx_mbps, tx_mbps) VALUES (?,?,?,?,?)",
                rows,
            )
            self.conn.commit()

    def add_alert(self, alert):
        self._execute(
            "INSERT INTO alerts (ts, severity, ip, name, reason, detail)"
            " VALUES (?,?,?,?,?,?)",
            (
                alert.get("ts", time.time()),
                alert.get("severity"),
                alert.get("ip"),
                alert.get("name"),
                alert.get("reason"),
                alert.get("detail"),
            ),
        )

    def add_trap(self, trap):
        self._execute(
            "INSERT INTO traps (ts, src, oid, message, varbinds)"
            " VALUES (?,?,?,?,?)",
            (
                trap.get("ts", time.time()),
                trap.get("src"),
                trap.get("oid"),
                trap.get("message"),
                json.dumps(trap.get("varbinds", [])),
            ),
        )

    def set_dns(self, ip, name):
        self._execute(
            "INSERT INTO dns_cache (ip, name, ts) VALUES (?,?,?)"
            " ON CONFLICT(ip) DO UPDATE SET name=excluded.name, ts=excluded.ts",
            (ip, name or "", time.time()),
        )

    def all_dns(self):
        with self._lock:
            rows = self.conn.execute(
                "SELECT ip, name FROM dns_cache WHERE name != ''"
            ).fetchall()
        return [(ip, name) for ip, name in rows]

    def host_history(self, ip, minutes=60, limit=1500):
        since = time.time() - max(1, int(minutes)) * 60
        with self._lock:
            rows = self.conn.execute(
                "SELECT ts, rx_mbps, tx_mbps, conns FROM host_samples"
                " WHERE ip=? AND ts>=? ORDER BY ts ASC LIMIT ?",
                (ip, since, limit),
            ).fetchall()
        return [
            {"ts": ts, "rx": rx, "tx": tx, "conns": conns}
            for ts, rx, tx, conns in rows
        ]

    def recent_alerts(self, limit=100):
        with self._lock:
            rows = self.conn.execute(
                "SELECT ts, severity, ip, name, reason, detail FROM alerts"
                " ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "ts": ts,
                "severity": sev,
                "ip": ip,
                "name": name,
                "reason": reason,
                "detail": detail,
            }
            for ts, sev, ip, name, reason, detail in rows
        ]

    def recent_traps(self, limit=100):
        with self._lock:
            rows = self.conn.execute(
                "SELECT ts, src, oid, message, varbinds FROM traps"
                " ORDER BY ts DESC LIMIT ?",
                (limit,),
            ).fetchall()
        result = []
        for ts, src, oid, message, varbinds in rows:
            try:
                parsed = json.loads(varbinds or "[]")
            except ValueError:
                parsed = []
            result.append(
                {
                    "ts": ts,
                    "src": src,
                    "oid": oid,
                    "message": message,
                    "varbinds": parsed,
                }
            )
        return result

    def prune(self):
        now = time.time()
        if now - self._last_prune < 3600:
            return
        self._last_prune = now
        cutoff = now - self.retention
        with self._lock:
            self.conn.execute("DELETE FROM host_samples WHERE ts < ?", (cutoff,))
            self.conn.execute(
                "DELETE FROM interface_samples WHERE ts < ?", (cutoff,)
            )
            self.conn.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,))
            self.conn.execute("DELETE FROM traps WHERE ts < ?", (cutoff,))
            self.conn.commit()
