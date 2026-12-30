#!/usr/bin/env python3
"""
Follow auth.log and print an alert when new lines trigger a rule.

    python -m ngo_shield.collector --log /var/log/auth.log --state state.json

It never prints log text, usernames or IP addresses, and never calls the model.

The state file remembers which file was being read (inode), how far (byte
offset) and the recent logins needed to rebuild the rule time windows. It holds
IP addresses, so treat it like the log itself. It is saved after every batch.
If the process dies between printing an alert and saving, that alert is printed
again on the next start: repeating is safer than losing it.
"""

import argparse
import json
import os
import signal
import sys
import threading
from datetime import datetime, timedelta
from pathlib import Path

from .parser import line_hash, parse_log_line
from .rules import RuleEngine

POLL_SECONDS = 2.0
BATCH_LINES = 1000
AUTH_EVENTS = ("authentication_failed", "authentication_success")


class Collector:

    def __init__(self, log_path, state_path):
        self.log_path = Path(log_path)
        self.rotated_path = Path(f"{log_path}.1")  # where logrotate puts the old file
        self.state_path = Path(state_path)
        self.file = None  # kept open, so a renamed file can still be finished
        self.inode = None
        self.offset = 0
        self.next_line_id = 1
        self.recent = []  # logins only: line ID, time, event type, IP and hash
        self.engine = RuleEngine()
        self.database = None
        database_url = os.environ.get("DATABASE_URL")
        if database_url:
            from .storage import Storage
            self.database = Storage(database_url)
            self.database.apply_migrations()
        self._load()

    # --- state ---

    def _load(self):
        try:
            state = json.loads(self.state_path.read_text())
            recent = [{**r, "timestamp": datetime.fromisoformat(r["timestamp"])}
                      for r in state["recent_records"]]
            self.inode, self.offset = state["inode"], state["offset"]
            self.next_line_id, self.recent = state["next_line_id"], recent
        except FileNotFoundError:
            return
        except (ValueError, KeyError, TypeError):
            print("State file is damaged; starting again", file=sys.stderr)
            return
        # Rebuild the rule windows. These alerts were already printed.
        self.engine.detect_events(self.recent)
        # A rebuilt burst may start at a later line, so give it its saved identity
        for ip, key in state.get("burst_keys", {}).items():
            if ip in self.engine.open_bursts:
                self.engine.open_bursts[ip]["key"] = key

    def _save(self):
        state = {
            "inode": self.inode,
            "offset": self.offset,
            "next_line_id": self.next_line_id,
            "recent_records": [{**r, "timestamp": r["timestamp"].isoformat()} for r in self.recent],
        }
        state["burst_keys"] = {ip: alert["key"]
                               for ip, alert in self.engine.open_bursts.items() if "key" in alert}
        temporary = self.state_path.with_name(self.state_path.name + ".tmp")
        temporary.write_text(json.dumps(state))
        os.replace(temporary, self.state_path)  # never leaves a half-written file

    # --- files ---

    @staticmethod
    def _stat(path):
        try:
            return path.stat()
        except FileNotFoundError:
            return None

    def _use(self, path, offset):
        if self.file:
            self.file.close()
        self.file = open(path, "rb")
        self.inode = os.fstat(self.file.fileno()).st_ino
        self.offset = offset

    def _open_first(self):
        """Open the file we were reading, even if it was renamed while stopped."""
        for path in (self.log_path, self.rotated_path):
            info = self._stat(path)
            if info and info.st_ino == self.inode:
                self._use(path, self.offset)
                return
        if self._stat(self.log_path):
            if self.inode is not None:
                print("Old log file not found; some lines may have been missed",
                      file=sys.stderr)
            self._use(self.log_path, 0)

    # --- reading ---

    def _read_batch(self, final):
        """Return complete lines. With final=True a last line without newline counts."""
        if os.fstat(self.file.fileno()).st_size < self.offset:
            self.offset = 0  # the file was truncated
        self.file.seek(self.offset)
        lines = []
        while len(lines) < BATCH_LINES:
            raw = self.file.readline()
            if not raw or not (raw.endswith(b"\n") or final):
                break
            self.offset += len(raw)
            lines.append(raw.decode("utf-8", errors="replace"))
        return lines

    def _process(self, lines):
        records = []
        for line in lines:
            record = parse_log_line(line, self.next_line_id)
            self.next_line_id += 1
            if record:
                record["line_hash"] = line_hash(record["raw_text"])
                records.append(record)

        # A burst open before this batch can grow and then close inside it
        already_open = list(self.engine.open_bursts.values())
        alerts = self.engine.detect_events(records)

        if self.database:
            touched = {id(a): a for a in
                       already_open + alerts + list(self.engine.open_bursts.values())}
            hashes = {r["line_id"]: r["line_hash"] for r in self.recent + records
                      if "line_hash" in r}
            # Commits before _drain saves progress, so a failure means reading again
            self.database.save_batch(records, list(touched.values()), hashes)

        for alert in alerts:
            print(f"{alert['rule_id']} {alert['severity']} {alert['description']} "
                  f"evidence:{alert['evidence']}", flush=True)

        self.recent += [
            {key: r[key] for key in
             ("line_id", "timestamp", "event_type", "source_ip", "line_hash")}
            for r in records if r["event_type"] in AUTH_EVENTS
        ]
        self._trim()

    def _trim(self):
        """Keep only logins inside the longest rule window, by log time."""
        if not self.recent:
            return
        window = timedelta(minutes=max(self.engine.config["auth_failures_time_window"],
                                       self.engine.config["auth_success_after_failures_time_window"]))
        newest = self.recent[-1]["timestamp"].timestamp()
        self.recent = [r for r in self.recent
                       if newest - r["timestamp"].timestamp() <= window.total_seconds()]

    def _drain(self, final=False):
        while True:
            lines = self._read_batch(final)
            if not lines:
                return
            self._process(lines)
            self._save()

    def poll(self):
        """Read everything new, following rotation."""
        if self.file is None:
            self._open_first()
        while self.file:
            current = self._stat(self.log_path)
            # Move on only once the new file has content. Until then the logger
            # may still be writing to the renamed one.
            rotated = current and current.st_ino != self.inode and current.st_size > 0
            self._drain(final=bool(rotated))
            if not rotated:
                return
            self._use(self.log_path, 0)
            self._save()

    def close(self):
        if self.file:
            self.file.close()
            self.file = None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Follow a log file and print alerts")
    parser.add_argument("--log", required=True, help="log file to follow")
    parser.add_argument("--state", required=True, help="file that remembers progress")
    parser.add_argument("--once", action="store_true", help="read what is there, then exit")
    args = parser.parse_args(argv)

    stop = threading.Event()
    for number in (signal.SIGTERM, signal.SIGINT):  # SIGTERM is what "docker stop" sends
        signal.signal(number, lambda *_: stop.set())

    collector = Collector(args.log, args.state)
    try:
        while not stop.is_set():
            try:
                collector.poll()
            except PermissionError as error:
                print(f"Cannot read or write: {error.filename}", file=sys.stderr)
                if args.once:
                    return 1
            if args.once:
                break
            stop.wait(POLL_SECONDS)
    finally:
        collector.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
