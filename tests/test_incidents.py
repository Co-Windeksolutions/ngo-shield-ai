"""PostgreSQL integration tests for saved incident statuses."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or ""
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL, reason="TEST_DATABASE_URL is required for PostgreSQL tests"
)

from ngo_shield.parser import parse_log_line
from ngo_shield.rules import RuleEngine
from ngo_shield.storage import Storage

STATUSES = ("new", "investigating", "resolved")


def fail_line(second, user, ip):
    return (f"Jan 15 10:00:{second:02d} host sshd[1]: Failed password for {user} "
            f"from {ip} port 5000 ssh2\n")


def parse_lines(lines):
    records = []
    for index, line in enumerate(lines, 1):
        record = parse_log_line(line, index)
        if record:
            records.append(record)
    return records


class IncidentPostgresTests(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.log = Path(self.folder.name) / "auth.log"
        self.state = Path(self.folder.name) / "collector-state.json"
        self.storage = Storage(TEST_DATABASE_URL)
        self.storage.apply_migrations()
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            has_history = connection.execute(
                "SELECT to_regclass('public.alert_status_history')"
            ).fetchone()[0]
            if has_history:
                connection.execute(
                    "TRUNCATE alert_status_history, alert_evidence, alerts, events"
                )
            else:
                connection.execute("TRUNCATE alert_evidence, alerts, events")

    def make_alert(self, user="incident-user", ip="192.0.2.10"):
        records = parse_lines([fail_line(second, user, ip) for second in range(5)])
        alerts = RuleEngine().detect_events(records)
        self.storage.save_batch(records, alerts)
        return next(alert for alert in self.storage.list_alerts()
                    if alert["evidence"][0]["user"] == user)

    def read_status(self, key):
        fresh_connection = Storage(TEST_DATABASE_URL)
        return next(alert for alert in fresh_connection.list_alerts()
                    if alert["alert_key"] == key)["status"]

    def test_default_status_is_new(self):
        alert = self.make_alert()
        self.assertEqual(alert["status"], "new")
        self.assertEqual(alert["history"], [])

    def test_status_change_and_history_survive_new_connection(self):
        alert = self.make_alert()
        from ngo_shield.incidents import change_status

        self.assertTrue(change_status(
            TEST_DATABASE_URL, alert["alert_key"], "new", "investigating"
        ))
        saved = Storage(TEST_DATABASE_URL).list_alerts()[0]
        self.assertEqual(saved["status"], "investigating")
        self.assertEqual(len(saved["history"]), 1)
        self.assertEqual(saved["history"][0]["old_status"], "new")
        self.assertEqual(saved["history"][0]["new_status"], "investigating")
        self.assertIsNotNone(saved["history"][0]["changed_at"])

    def test_stale_old_status_does_not_overwrite_current_value(self):
        alert = self.make_alert()
        from ngo_shield.incidents import change_status

        change_status(TEST_DATABASE_URL, alert["alert_key"], "new", "investigating")
        changed = change_status(TEST_DATABASE_URL, alert["alert_key"], "new", "resolved")
        saved = Storage(TEST_DATABASE_URL).list_alerts()[0]
        self.assertFalse(changed)
        self.assertEqual(saved["status"], "investigating")
        self.assertEqual(len(saved["history"]), 1)

    def test_invalid_and_no_change_statuses_are_rejected(self):
        alert = self.make_alert()
        from ngo_shield.incidents import change_status

        for old, new in (("new", "unknown"), ("unknown", "resolved"), ("new", "new")):
            with self.subTest(old=old, new=new):
                with self.assertRaises(ValueError):
                    change_status(TEST_DATABASE_URL, alert["alert_key"], old, new)
        saved = Storage(TEST_DATABASE_URL).list_alerts()[0]
        self.assertEqual(saved["status"], "new")
        self.assertEqual(saved["history"], [])

    def test_migration_adds_status_to_existing_alerts(self):
        alert = self.make_alert()
        import psycopg
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            connection.execute("DROP TABLE IF EXISTS alert_status_history")
            connection.execute("ALTER TABLE alerts DROP COLUMN IF EXISTS status")

        self.storage.apply_migrations()
        migrated = Storage(TEST_DATABASE_URL).list_alerts()[0]
        self.assertEqual(migrated["alert_key"], alert["alert_key"])
        self.assertEqual(migrated["status"], "new")

    def test_new_evidence_reopens_resolved_alert_atomically(self):
        alert = self.make_alert()
        from ngo_shield.incidents import change_status

        change_status(TEST_DATABASE_URL, alert["alert_key"], "new", "resolved")
        extra = parse_lines([fail_line(5, "incident-user", "192.0.2.10")])[0]
        all_hashes = {
            record["line_id"]: record["line_hash"]
            for record in alert["evidence"]
        }
        from ngo_shield.parser import line_hash
        all_hashes[extra["line_id"]] = line_hash(extra["raw_text"])
        continuing_alert = {
            "key": alert["alert_key"],
            "rule_id": alert["rule_id"],
            "severity": alert["severity"],
            "description": alert["description"],
            "evidence": [1, 2, 3, 4, 5, 6],
        }
        self.storage.save_batch([extra], [continuing_alert], all_hashes)
        saved = Storage(TEST_DATABASE_URL).list_alerts()[0]
        self.assertEqual(saved["status"], "new")
        self.assertEqual(len(saved["evidence"]), 6)
        self.assertEqual(
            [(entry["old_status"], entry["new_status"]) for entry in saved["history"]],
            [("new", "resolved"), ("resolved", "new")],
        )

    def test_rereading_existing_evidence_does_not_reopen_resolved_alert(self):
        alert = self.make_alert()
        from ngo_shield.incidents import change_status
        from ngo_shield.parser import line_hash

        change_status(TEST_DATABASE_URL, alert["alert_key"], "new", "resolved")
        record = parse_lines([fail_line(0, "incident-user", "192.0.2.10")])[0]
        replayed = {
            "key": alert["alert_key"],
            "rule_id": alert["rule_id"],
            "severity": alert["severity"],
            "description": alert["description"],
            "evidence": [e["line_id"] for e in alert["evidence"]],
        }
        hashes = {e["line_id"]: e["line_hash"] for e in alert["evidence"]}
        self.storage.save_batch([record], [replayed], hashes)
        saved = Storage(TEST_DATABASE_URL).list_alerts()[0]
        self.assertEqual(saved["status"], "resolved")
        self.assertEqual(len(saved["history"]), 1)

    def test_dashboard_can_change_status(self):
        self.make_alert()
        from streamlit.testing.v1 import AppTest

        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}):
            page = AppTest.from_file(str(ROOT / "dashboard.py"))
            page.session_state["user"] = "incident-test"
            page.run()
            status_box = page.selectbox[0]
            status_box.select("investigating").run()
            save_button = next(button for button in page.button
                               if button.label == "Save status")
            save_button.click().run()
        saved = Storage(TEST_DATABASE_URL).list_alerts()[0]
        self.assertEqual(saved["status"], "investigating")
        self.assertEqual(len(saved["history"]), 1)

    def test_status_filter_defaults_to_new_and_investigating(self):
        self.make_alert("visible-new", "192.0.2.20")
        resolved = self.make_alert("hidden-resolved", "192.0.2.21")
        from ngo_shield.incidents import change_status
        change_status(TEST_DATABASE_URL, resolved["alert_key"], "new", "resolved")
        from streamlit.testing.v1 import AppTest

        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}):
            page = AppTest.from_file(str(ROOT / "dashboard.py"))
            page.session_state["user"] = "incident-test"
            page.run()
        text = " ".join(element.value for element in page.text)
        self.assertIn("visible-new", text)
        self.assertNotIn("hidden-resolved", text)

    def test_status_is_not_sent_to_the_model(self):
        alert = self.make_alert()
        self.assertIn("status", alert)
        from dashboard import model_alert_for_explanation

        model_alert = model_alert_for_explanation(alert)
        serialized = json.dumps(model_alert)
        self.assertEqual(set(model_alert), {"rule_id", "severity", "description"})
        self.assertNotIn("status", serialized)
        self.assertNotIn("history", serialized)

    def _page_with_resolved_selected(self):
        from streamlit.testing.v1 import AppTest
        page = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=30)
        page.session_state["user"] = "incident-test"
        page.run()
        page.selectbox[0].select("resolved").run()
        return page

    def test_stale_page_cannot_overwrite_another_persons_change(self):
        alert = self.make_alert()
        from ngo_shield.incidents import change_status

        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}):
            page = self._page_with_resolved_selected()
            change_status(TEST_DATABASE_URL, alert["alert_key"], "new", "investigating")
            next(b for b in page.button if b.label == "Save status").click().run()
        self.assertEqual(self.read_status(alert["alert_key"]), "investigating")
        self.assertTrue(page.warning)

    def test_select_box_follows_a_change_made_elsewhere(self):
        alert = self.make_alert()
        from ngo_shield.incidents import change_status

        change_status(TEST_DATABASE_URL, alert["alert_key"], "new", "investigating")
        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}):
            page = self._page_with_resolved_selected()
            change_status(TEST_DATABASE_URL, alert["alert_key"], "investigating", "new")
            page.run()
        self.assertEqual(page.selectbox[0].value, "new")


if __name__ == "__main__":
    unittest.main()
