#!/usr/bin/env python3
"""Tests for the live collector: restarts, rotation, truncation and privacy."""

import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ngo_shield.collector import Collector, main
from ngo_shield.rules import RuleEngine


def fail(second, user="john", minute=0):
    return (f"Jan 15 10:{minute:02d}:{second:02d} host sshd[1]: "
            f"Failed password for {user} from 192.0.2.10 port 5000 ssh2\n")


def ok(second):
    return (f"Jan 15 10:00:{second:02d} host sshd[1]: "
            f"Accepted password for john from 192.0.2.10 port 5000 ssh2\n")


NOISE = "Jan 15 09:00:00 host cron[1]: nothing\n"


class Base(unittest.TestCase):

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.log = Path(folder.name) / "auth.log"
        self.old = Path(folder.name) / "auth.log.1"
        self.state = Path(folder.name) / "state.json"

    def write(self, *lines, path=None):
        with open(path or self.log, "a") as handle:
            handle.write("".join(lines))

    def rotate(self):
        os.rename(self.log, self.old)

    def poll(self, collector):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            collector.poll()
        return out.getvalue()

    def run_once(self):
        """A fresh process: new collector, read, close."""
        collector = Collector(self.log, self.state)
        try:
            return self.poll(collector)
        finally:
            collector.close()

    def running(self):
        collector = Collector(self.log, self.state)
        self.addCleanup(collector.close)
        return collector


class TestReading(Base):

    def test_alert_once_without_names_or_addresses(self):
        self.write(*(fail(s) for s in range(5)))
        output = self.run_once()
        self.assertIn("AUTH-001", output)
        self.assertIn("evidence:[1, 2, 3, 4, 5]", output)
        self.assertNotIn("john", output)
        self.assertNotIn("192.0.2.10", output)
        self.assertEqual(self.run_once(), "")

    def test_reads_far_more_than_one_batch(self):
        self.write(NOISE * 2500, *(fail(s) for s in range(5)))
        self.assertIn("evidence:[2501, 2502, 2503, 2504, 2505]", self.run_once())

    def test_partial_line_waits_for_its_newline(self):
        line = fail(4)
        self.write(*(fail(s) for s in range(4)), line[:30])
        self.assertEqual(self.run_once(), "")
        self.write(line[30:])
        self.assertIn("evidence:[1, 2, 3, 4, 5]", self.run_once())

    def test_bad_byte_does_not_crash(self):
        self.log.write_bytes(b"Jan 15 10:00:00 host sshd[1]: \xff\n")
        self.write(*(fail(s) for s in range(5)))
        self.assertIn("AUTH-001", self.run_once())

    def test_missing_file_then_created(self):
        collector = self.running()
        self.assertEqual(self.poll(collector), "")
        self.write(*(fail(s) for s in range(5)))
        self.assertIn("AUTH-001", self.poll(collector))

    def test_truncated_file_is_read_from_the_start(self):
        self.write(NOISE * 50)
        self.run_once()
        self.log.write_text("".join(fail(s) for s in range(5)))
        self.assertIn("AUTH-001", self.run_once())


class TestRestart(Base):

    def test_burst_split_by_a_restart(self):
        self.write(*(fail(s) for s in range(3)))
        self.assertEqual(self.run_once(), "")
        self.write(fail(3), fail(4))
        self.assertIn("evidence:[1, 2, 3, 4, 5]", self.run_once())

    def test_growing_burst_is_not_printed_again(self):
        self.write(*(fail(s) for s in range(5)))
        self.run_once()
        self.write(fail(5), fail(6))
        self.assertEqual(self.run_once(), "")

    def test_success_after_restart_raises_auth002(self):
        self.write(*(fail(s) for s in range(5)))
        self.run_once()
        self.write(ok(30))
        self.assertIn("AUTH-002", self.run_once())

    def test_state_has_no_log_text_or_username(self):
        self.write(*(fail(s, user="secretname") for s in range(5)))
        self.run_once()
        text = self.state.read_text()
        for value in ("secretname", "raw_text", "Failed password"):
            self.assertNotIn(value, text)

    def test_state_keeps_only_the_recent_window(self):
        self.write(*(fail(0, minute=m) for m in range(40)))
        self.run_once()
        self.assertEqual(len(json.loads(self.state.read_text())["recent_records"]), 11)

    def test_damaged_state_starts_again(self):
        self.state.write_text("{not json")
        self.write(*(fail(s) for s in range(5)))
        self.assertIn("AUTH-001", self.run_once())


class TestRotation(Base):

    def test_rotation_while_stopped(self):
        self.write(*(fail(s) for s in range(3)))
        self.run_once()
        self.write(fail(3), fail(4))  # written after we stopped, before rotation
        self.rotate()
        self.write(NOISE)
        output = self.run_once()
        self.assertIn("evidence:[1, 2, 3, 4, 5]", output)
        self.assertEqual(self.run_once(), "")

    def test_rotation_while_running(self):
        self.write(*(fail(s) for s in range(3)))
        collector = self.running()
        self.poll(collector)
        self.write(fail(3))
        self.rotate()
        self.write(fail(4))
        self.assertIn("evidence:[1, 2, 3, 4, 5]", self.poll(collector))

    def test_late_lines_in_the_renamed_file_are_not_lost(self):
        self.write(*(fail(s) for s in range(3)))
        collector = self.running()
        self.poll(collector)
        self.rotate()
        self.log.touch()  # new file exists, logger still writes to the old one
        self.poll(collector)
        self.write(fail(3), fail(4), path=self.old)
        self.assertIn("AUTH-001", self.poll(collector))


class TestRunningProcess(Base):

    def test_docker_stop_saves_and_next_start_does_not_repeat(self):
        self.write(*(fail(s) for s in range(5)))
        process = subprocess.Popen(
            [sys.executable, "-m", "ngo_shield.collector", "--log", str(self.log),
             "--state", str(self.state)], cwd=ROOT, stdout=subprocess.PIPE, text=True)
        self.addCleanup(process.kill)
        self.assertIn("AUTH-001", process.stdout.readline())
        deadline = time.time() + 10
        while not self.state.exists() and time.time() < deadline:
            time.sleep(0.05)
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(timeout=10), 0)
        process.stdout.close()
        self.assertEqual(self.run_once(), "")

    def test_once_returns_zero(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--log", str(self.log), "--state", str(self.state), "--once"]), 0)


class TestEngineStaysSmall(unittest.TestCase):

    def test_old_failures_are_forgotten_between_batches(self):
        engine = RuleEngine()

        def record(line_id, minute, ip):
            return {"line_id": line_id, "event_type": "authentication_failed",
                    "source_ip": ip, "timestamp": f"Jan 15 10:{minute:02d}:00"}

        engine.detect_events([record(1, 0, "192.0.2.1")])
        engine.detect_events([record(2, 30, "192.0.2.2")])
        self.assertEqual(list(engine.failures), ["192.0.2.2"])


if __name__ == "__main__":
    unittest.main()
