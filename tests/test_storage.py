"""PostgreSQL integration tests for persistent alert storage."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or ""
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL, reason="TEST_DATABASE_URL is required for PostgreSQL tests"
)

from ngo_shield.collector import Collector
from ngo_shield.parser import parse_log_line
from ngo_shield.rules import RuleEngine
from ngo_shield.storage import Storage


def failed_line(minute, second, user="testuser", ip="192.0.2.10"):
    return (f"Jan 15 10:{minute:02d}:{second:02d} host sshd[1]: Failed password "
            f"for {user} from {ip} port 5000 ssh2\n")


def success_line(minute, second, user="testuser", ip="192.0.2.10"):
    return (f"Jan 15 10:{minute:02d}:{second:02d} host sshd[1]: Accepted password "
            f"for {user} from {ip} port 5000 ssh2\n")


class StoragePostgresTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.log = Path(self.folder.name) / "auth.log"
        self.state = Path(self.folder.name) / "collector-state.json"
        self.storage = Storage(TEST_DATABASE_URL)
        self.storage.apply_migrations()
        import psycopg
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            connection.execute("TRUNCATE alert_evidence, alerts, events")

    def write(self, *lines):
        with self.log.open("a", encoding="utf-8") as handle:
            handle.writelines(lines)

    def run_collector(self):
        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}):
            collector = Collector(self.log, self.state)
        output = io.StringIO()
        try:
            with redirect_stdout(output):
                collector.poll()
        finally:
            collector.close()
        return output.getvalue()

    def alerts(self):
        return self.storage.list_alerts()

    def test_alert_survives_a_new_database_connection(self):
        self.write(*(failed_line(0, second) for second in range(5)))
        output = self.run_collector()
        self.assertIn("AUTH-001", output)
        found = Storage(TEST_DATABASE_URL).list_alerts()
        self.assertEqual([item["rule_id"] for item in found], ["AUTH-001"])
        self.assertEqual(len(found[0]["evidence"]), 5)

    def test_same_log_read_twice_creates_one_alert(self):
        lines = [failed_line(0, second) for second in range(5)]
        records = [parse_log_line(line, index) for index, line in enumerate(lines, 1)]
        alerts = RuleEngine().detect_events(records)
        self.storage.save_batch(records, alerts)
        self.storage.save_batch(records, alerts)
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(len(self.alerts()[0]["evidence"]), 5)

    def test_lost_state_and_log_reread_does_not_duplicate_alert(self):
        self.write(*(failed_line(0, second) for second in range(5)))
        self.run_collector()
        self.state.unlink()
        self.assertIn("AUTH-001", self.run_collector())
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(len(self.alerts()[0]["evidence"]), 5)

    def test_growing_burst_adds_evidence_not_another_alert(self):
        self.write(*(failed_line(0, second) for second in range(5)))
        self.run_collector()
        self.write(failed_line(0, 5), failed_line(0, 6))
        self.assertEqual(self.run_collector(), "")
        saved = self.alerts()
        self.assertEqual(len(saved), 1)
        self.assertEqual(len(saved[0]["evidence"]), 7)

    def test_restart_during_burst_longer_than_ten_minutes_is_idempotent(self):
        self.write(*(failed_line(0, second) for second in range(5)))
        self.run_collector()
        self.write(*(failed_line(minute, 0) for minute in range(1, 11)))
        self.run_collector()
        self.write(*(failed_line(minute, 0) for minute in range(11, 15)))
        self.run_collector()
        saved = self.alerts()
        self.assertEqual(len(saved), 1)
        self.assertEqual(len(saved[0]["evidence"]), 19)

    def test_database_failure_does_not_advance_state(self):
        self.write(*(failed_line(0, second) for second in range(5)))
        with patch.dict(os.environ, {"DATABASE_URL": "postgresql://127.0.0.1:1/no_db"}):
            with self.assertRaises(Exception):
                collector = Collector(self.log, self.state)
                try:
                    collector.poll()
                finally:
                    collector.close()
        self.assertFalse(self.state.exists())

    def test_sql_injection_username_is_stored_as_plain_text(self):
        username = "x'; DROP TABLE alerts;--"
        line = failed_line(0, 1, user=username)
        record = parse_log_line(line, 1)
        self.storage.save_batch([record], [])
        rows = self.storage.list_events()
        self.assertEqual(rows[0]["user"], username)
        self.assertEqual(len(self.alerts()), 0)
        self.storage.save_batch(
            [parse_log_line(failed_line(0, second, user=username), second + 1)
             for second in range(5)],
            RuleEngine().detect_events([
                parse_log_line(failed_line(0, second, user=username), second + 1)
                for second in range(5)
            ]),
        )
        self.assertEqual(len(self.alerts()), 1)

    def test_saved_alert_metadata_passed_to_model_excludes_raw_evidence(self):
        username = "private-user"
        ip = "192.0.2.77"
        records = [parse_log_line(failed_line(0, second, username, ip), second + 1)
                   for second in range(5)]
        self.storage.save_batch(records, RuleEngine().detect_events(records))
        saved_alert = self.alerts()[0]
        from dashboard import model_alert_for_explanation
        sent_alert = model_alert_for_explanation(saved_alert)
        serialized = json.dumps(sent_alert, default=str)
        self.assertEqual(set(sent_alert), {"rule_id", "severity", "description"})
        self.assertNotIn(username, serialized)
        self.assertNotIn(ip, serialized)
        self.assertNotIn("raw_text", serialized)

    def test_raw_values_are_redacted_before_model_call(self):
        username = "private-user"
        ip = "192.0.2.77"
        records = [parse_log_line(failed_line(0, second, username, ip), second + 1)
                   for second in range(5)]
        self.storage.save_batch(records, RuleEngine().detect_events(records))
        saved_alert = self.alerts()[0]
        from dashboard import model_evidence_for_alert
        sent = model_evidence_for_alert(saved_alert)
        self.assertTrue(sent)
        serialized = json.dumps(sent, default=str)
        self.assertNotIn(username, serialized)
        self.assertNotIn(ip, serialized)
        self.assertNotIn("raw_text", serialized)
        self.assertTrue(all(set(record) <= {
            "line_id", "timestamp", "host", "program", "pid", "event_type",
            "user", "source_ip"
        } for record in sent))

    def test_brute_force_then_success_saves_both_alerts(self):
        self.write(*(failed_line(0, s) for s in range(5)), success_line(0, 9))
        self.run_collector()
        self.assertEqual(sorted(a["rule_id"] for a in self.alerts()), ["AUTH-001", "AUTH-002"])

    def test_two_bursts_in_one_batch_are_both_saved(self):
        self.write(*(failed_line(0, s) for s in range(5)), *(failed_line(40, s) for s in range(5)))
        self.run_collector()
        self.assertEqual([len(a["evidence"]) for a in self.alerts()], [5, 5])

    def test_burst_that_grows_then_closes_in_a_later_batch_keeps_all_lines(self):
        self.write(*(failed_line(0, s) for s in range(5)))
        self.run_collector()
        self.write(failed_line(0, 5), failed_line(40, 0))
        self.run_collector()
        self.assertEqual([len(a["evidence"]) for a in self.alerts()], [6])

    def test_lost_state_never_attaches_another_attackers_lines(self):
        self.write(*(failed_line(0, s) for s in range(5)))
        self.run_collector()
        self.state.unlink()
        self.log.unlink()
        other = "198.51.100.7"
        self.write(*(failed_line(30, s, ip=other) for s in range(5)))
        self.run_collector()
        self.write(failed_line(30, 6, ip=other))
        self.run_collector()
        for alert in self.alerts():
            self.assertEqual(len({r["source_ip"] for r in alert["evidence"]}), 1)

    def test_nul_byte_does_not_stop_the_collector(self):
        self.write(*(failed_line(0, s, user="a\x00b") for s in range(5)))
        self.run_collector()
        self.assertEqual(len(self.alerts()), 1)

    def test_saved_explanation_survives_a_rerun(self):
        from streamlit.testing.v1 import AppTest
        from ngo_shield.llm import Explanation, OllamaProvider
        self.write(*(failed_line(0, s) for s in range(5)))
        self.run_collector()
        answer = Explanation("Five failures", [1], "high", ["Check"])
        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}), \
                patch.object(OllamaProvider, "generate_explanation", return_value=answer):
            page = AppTest.from_file(str(ROOT / "dashboard.py"))
            page.session_state["user"] = "storage-test"
            page.run()
            page.button[0].click().run()
            page.run()
            self.assertIn("Summary: Five failures", [t.value for t in page.text])


if __name__ == "__main__":
    unittest.main()
