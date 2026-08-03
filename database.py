"""
database.py - SQLite persistence layer for LocalNetSpy
Handles all DB operations: devices, packets, DNS queries, traffic stats.
"""

import sqlite3
import threading
from datetime import datetime
from pathlib import Path

DB_PATH = Path("netspy.db")
_lock = threading.Lock()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # better concurrency
    return conn


def init_db():
    """Create all tables if they don't exist."""
    with get_conn() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS devices (
                mac         TEXT PRIMARY KEY,
                ip          TEXT,
                hostname    TEXT,
                vendor      TEXT,
                first_seen  TEXT,
                last_seen   TEXT,
                is_known    INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS traffic (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          TEXT NOT NULL,
                src_mac     TEXT,
                dst_mac     TEXT,
                src_ip      TEXT,
                dst_ip      TEXT,
                protocol    TEXT,
                src_port    INTEGER,
                dst_port    INTEGER,
                length      INTEGER,
                info        TEXT
            );

            CREATE TABLE IF NOT EXISTS dns_queries (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          TEXT NOT NULL,
                src_ip      TEXT,
                query       TEXT,
                qtype       TEXT
            );

            CREATE TABLE IF NOT EXISTS bandwidth (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          TEXT NOT NULL,
                mac         TEXT,
                bytes_out   INTEGER DEFAULT 0,
                bytes_in    INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_traffic_ts  ON traffic(ts);
            CREATE INDEX IF NOT EXISTS idx_dns_query   ON dns_queries(query);
            CREATE INDEX IF NOT EXISTS idx_bw_mac      ON bandwidth(mac);
        """)

        # Heal any pre-existing rows with mixed-case MACs (from before MACs were
        # normalised): merge each uppercase row into its lowercase twin, carrying
        # over the trusted flag, so a device can't appear twice.
        for d in conn.execute("SELECT * FROM devices WHERE mac != lower(mac)").fetchall():
            lm   = d["mac"].lower()
            twin = conn.execute("SELECT is_known FROM devices WHERE mac=?", (lm,)).fetchone()
            if twin:
                if d["is_known"]:
                    conn.execute("UPDATE devices SET is_known=1 WHERE mac=?", (lm,))
                conn.execute("DELETE FROM devices WHERE mac=?", (d["mac"],))
            else:
                conn.execute("UPDATE devices SET mac=? WHERE mac=?", (lm, d["mac"]))
    print("[DB] Database initialised ->", DB_PATH)


# ── Device helpers ────────────────────────────────────────────────────────────

def upsert_device(mac: str, ip: str, hostname: str = "", vendor: str = "") -> bool:
    """Insert or update a device. Returns True if this is a NEW device."""
    mac = (mac or "").lower()   # normalise so 0E:.. and 0e:.. are the same device
    now = datetime.utcnow().isoformat()
    with _lock, get_conn() as conn:
        existing = conn.execute(
            "SELECT mac FROM devices WHERE mac=?", (mac,)
        ).fetchone()
        if existing:
            conn.execute(
                "UPDATE devices SET ip=?, last_seen=?, hostname=COALESCE(NULLIF(?,''), hostname), "
                "vendor=COALESCE(NULLIF(?,''), vendor) WHERE mac=?",
                (ip, now, hostname, vendor, mac)
            )
            return False
        else:
            conn.execute(
                "INSERT INTO devices(mac,ip,hostname,vendor,first_seen,last_seen) VALUES(?,?,?,?,?,?)",
                (mac, ip, hostname, vendor, now, now)
            )
            return True  # new device alert!


def get_all_devices():
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM devices ORDER BY last_seen DESC"
        ).fetchall()]


def mark_known(mac: str) -> bool:
    """Flag a device as known/trusted. Returns False if the MAC isn't in the DB."""
    with _lock, get_conn() as conn:
        cur = conn.execute("UPDATE devices SET is_known=1 WHERE mac=?", ((mac or "").lower(),))
        return cur.rowcount > 0


def mark_unknown(mac: str) -> bool:
    """Clear the known/trusted flag. Returns False if the MAC isn't in the DB."""
    with _lock, get_conn() as conn:
        cur = conn.execute("UPDATE devices SET is_known=0 WHERE mac=?", ((mac or "").lower(),))
        return cur.rowcount > 0


# ── Traffic helpers ───────────────────────────────────────────────────────────

def insert_packet(src_mac, dst_mac, src_ip, dst_ip, protocol,
                  src_port, dst_port, length, info=""):
    now = datetime.utcnow().isoformat()
    with _lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO traffic(ts,src_mac,dst_mac,src_ip,dst_ip,protocol,"
            "src_port,dst_port,length,info) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (now, src_mac, dst_mac, src_ip, dst_ip, protocol,
             src_port, dst_port, length, info)
        )


def get_recent_packets(limit: int = 200):
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM traffic ORDER BY ts DESC LIMIT ?", (limit,)
        ).fetchall()]


# ── DNS helpers ───────────────────────────────────────────────────────────────

def insert_dns(src_ip: str, query: str, qtype: str = "A"):
    now = datetime.utcnow().isoformat()
    with _lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO dns_queries(ts,src_ip,query,qtype) VALUES(?,?,?,?)",
            (now, src_ip, query, qtype)
        )


def get_top_domains(limit: int = 20):
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT query, COUNT(*) AS hits FROM dns_queries "
            "GROUP BY query ORDER BY hits DESC LIMIT ?", (limit,)
        ).fetchall()]


# ── Bandwidth helpers ─────────────────────────────────────────────────────────

def record_bandwidth(mac: str, bytes_out: int, bytes_in: int):
    now = datetime.utcnow().isoformat()
    with _lock, get_conn() as conn:
        conn.execute(
            "INSERT INTO bandwidth(ts,mac,bytes_out,bytes_in) VALUES(?,?,?,?)",
            (now, mac, bytes_out, bytes_in)
        )


def get_bandwidth_totals():
    """Returns aggregated bytes per MAC address."""
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            "SELECT mac, SUM(bytes_out) AS total_out, SUM(bytes_in) AS total_in "
            "FROM bandwidth GROUP BY mac"
        ).fetchall()]


def get_bandwidth_timeseries(minutes: int = 10):
    """Returns per-minute total bytes for the last N minutes."""
    with get_conn() as conn:
        return [dict(r) for r in conn.execute(
            """
            SELECT strftime('%Y-%m-%dT%H:%M', ts) AS minute,
                   SUM(bytes_out + bytes_in) AS total_bytes
            FROM bandwidth
            WHERE ts >= datetime('now', ?)
            GROUP BY minute ORDER BY minute
            """,
            (f"-{minutes} minutes",)
        ).fetchall()]
