"""PostgreSQL persistence for parsed security events and rule alerts."""

import hashlib
from pathlib import Path
from typing import Dict, Iterable, List

import psycopg

from .parser import line_hash


MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"
PERSISTED_EVENTS = {
    "authentication_failed",
    "authentication_success",
    "account_change",
}


def make_alert_key(rule_id: str, first_line_hash: str) -> str:
    """Build the stable unique key required for an alert."""
    return hashlib.sha256((rule_id + first_line_hash).encode("utf-8")).hexdigest()


def _clean(value):
    """PostgreSQL text cannot hold a zero byte, and an attacker could send one."""
    return value.replace("\x00", "\ufffd") if isinstance(value, str) else value


class Storage:
    """Database operations use parameterized queries and per-batch transactions."""

    def __init__(self, database_url: str):
        if not database_url:
            raise ValueError("database_url must be set")
        self.database_url = database_url

    def apply_migrations(self) -> None:
        """Apply the idempotent SQL migrations."""
        with psycopg.connect(self.database_url) as connection:
            for migration in sorted(MIGRATIONS.glob("*.sql")):
                connection.execute(migration.read_text(encoding="utf-8"))

    def save_batch(self, records: Iterable[Dict], alerts: Iterable[Dict],
                   known_hashes: Dict[int, str] = None) -> None:
        """
        Insert events, alerts and their evidence in one transaction.

        Evidence is linked only by line hash. Line numbers restart if the state
        file is lost, so they are never used to search the database.
        known_hashes maps line numbers from earlier batches to their hashes.
        Each saved alert gets a "key" that later batches reuse.
        """
        hashes = dict(known_hashes or {})

        with psycopg.connect(self.database_url) as connection:
            for record in records:
                if record.get("event_type") not in PERSISTED_EVENTS:
                    continue
                digest = line_hash(record["raw_text"])
                hashes[record["line_id"]] = digest
                connection.execute(
                    """INSERT INTO events
                       (line_hash, line_id, time, host, program, pid, event_type, \"user\", source_ip, raw_text)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                       ON CONFLICT (line_hash) DO NOTHING""",
                    (digest, record["line_id"], record["timestamp"], _clean(record["host"]),
                     _clean(record.get("program", "")), record.get("pid"), record["event_type"],
                     _clean(record["user"]), _clean(record["source_ip"]),
                     _clean(record["raw_text"])),
                )

            for alert in alerts:
                key = alert.get("key")
                if not key:
                    first_hash = hashes.get(alert["evidence"][0])
                    if not first_hash:
                        continue
                    key = alert["key"] = make_alert_key(alert["rule_id"], first_hash)
                connection.execute(
                    """INSERT INTO alerts (alert_key, rule_id, severity, description)
                       VALUES (%s, %s, %s, %s)
                       ON CONFLICT (alert_key) DO NOTHING""",
                    (key, alert["rule_id"], alert["severity"], alert["description"]),
                )
                for line_id in alert["evidence"]:
                    if line_id in hashes:  # older lines were linked in earlier batches
                        inserted = connection.execute(
                            """INSERT INTO alert_evidence (alert_key, line_hash)
                               VALUES (%s, %s)
                               ON CONFLICT (alert_key, line_hash) DO NOTHING
                               RETURNING line_hash""",
                            (key, hashes[line_id]),
                        ).fetchone()
                        if inserted:
                            reopened = connection.execute(
                                """UPDATE alerts SET status = 'new'
                                   WHERE alert_key = %s AND status = 'resolved'
                                   RETURNING alert_key""",
                                (key,),
                            ).fetchone()
                            if reopened:
                                connection.execute(
                                    """INSERT INTO alert_status_history
                                           (alert_key, old_status, new_status)
                                       VALUES (%s, 'resolved', 'new')""",
                                    (key,),
                                )

    def list_alerts(self) -> List[Dict]:
        """Return saved alerts with complete event records for their evidence."""
        with psycopg.connect(self.database_url) as connection:
            rows = connection.execute(
                """SELECT a.alert_key, a.rule_id, a.severity, a.description,
                          a.status, a.created_at, e.line_id, e.time, e.host,
                          e.program, e.pid, e.event_type, e.\"user\", e.source_ip,
                          e.raw_text, ev.line_hash
                   FROM alerts a
                   LEFT JOIN alert_evidence ev ON ev.alert_key = a.alert_key
                   LEFT JOIN events e ON e.line_hash = ev.line_hash
                   ORDER BY a.created_at, a.alert_key, e.time, e.line_id"""
            ).fetchall()
            history_rows = connection.execute(
                """SELECT alert_key, old_status, new_status, changed_at
                   FROM alert_status_history
                   ORDER BY changed_at, alert_key"""
            ).fetchall()

        result = []
        by_key = {}
        for row in rows:
            key, rule_id, severity, description, status, created_at = row[:6]
            if key not in by_key:
                alert = {
                    "alert_key": key.strip(),
                    "rule_id": rule_id,
                    "severity": severity,
                    "description": description,
                    "status": status,
                    "created_at": created_at,
                    "history": [],
                    "evidence": [],
                }
                by_key[key] = alert
                result.append(alert)
            if row[6] is not None:
                by_key[key]["evidence"].append({
                    "line_id": row[6],
                    "timestamp": row[7],
                    "host": row[8],
                    "program": row[9],
                    "pid": row[10],
                    "event_type": row[11],
                    "user": row[12],
                    "source_ip": row[13],
                    "raw_text": row[14],
                    "line_hash": row[15].strip(),
                })
        for key, old_status, new_status, changed_at in history_rows:
            if key in by_key:
                by_key[key]["history"].append({
                    "old_status": old_status,
                    "new_status": new_status,
                    "changed_at": changed_at,
                })
        return result

    def list_events(self) -> List[Dict]:
        """Return persisted events; exposed for audits and integration tests."""
        with psycopg.connect(self.database_url) as connection:
            rows = connection.execute(
                """SELECT line_hash, line_id, time, host, program, pid, event_type,
                          \"user\", source_ip, raw_text
                   FROM events ORDER BY line_id, line_hash"""
            ).fetchall()
        return [{
            "line_hash": row[0].strip(),
            "line_id": row[1],
            "timestamp": row[2],
            "host": row[3],
            "program": row[4],
            "pid": row[5],
            "event_type": row[6],
            "user": row[7],
            "source_ip": row[8],
            "raw_text": row[9],
        } for row in rows]
