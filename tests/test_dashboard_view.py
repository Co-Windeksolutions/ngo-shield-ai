#!/usr/bin/env python3
"""Dashboard layout: summary tiles, time range, alert selection and refresh."""

import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or ""
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL, reason="TEST_DATABASE_URL is required for PostgreSQL tests"
)

from ngo_shield.llm import Explanation, OllamaProvider
from ngo_shield.parser import parse_log_line
from ngo_shield.rules import RuleEngine
from ngo_shield.storage import Storage


class DashboardViewTests(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.storage = Storage(TEST_DATABASE_URL)
        self.storage.apply_migrations()
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            connection.execute(
                "TRUNCATE alert_status_history, alert_evidence, alerts, events")
        env = patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL})
        env.start()
        self.addCleanup(env.stop)
        self.model = patch.object(
            OllamaProvider, "generate_explanation",
            return_value=Explanation("Five failures", [1], "high", ["Check"])).start()
        self.addCleanup(patch.stopall)

    def add_attack(self, hours_ago, ip, user="alice"):
        """Five failures from one address, raising one AUTH-001 alert."""
        start = datetime.now(timezone.utc) - timedelta(hours=hours_ago)
        lines = [
            f"{(start + timedelta(seconds=i)).isoformat()} host sshd[1]: "
            f"Failed password for {user} from {ip} port 5000 ssh2" for i in range(5)]
        records = [parse_log_line(line, i) for i, line in enumerate(lines, 1)]
        self.storage.save_batch(records, RuleEngine().detect_events(records))

    def page(self):
        page = __import__("streamlit.testing.v1", fromlist=["AppTest"]).AppTest.from_file(
            str(ROOT / "dashboard.py"), default_timeout=30)
        page.session_state["user"] = "view-test"
        return page.run()

    @staticmethod
    def texts(page):
        return " ".join(element.value for element in page.text)

    def test_tiles_count_alerts_by_status(self):
        self.add_attack(1, "192.0.2.1")
        self.add_attack(2, "192.0.2.2")
        tiles = {m.label: m.value for m in self.page().metric}
        self.assertEqual(tiles, {"New": "2", "Investigating": "0",
                                 "High severity open": "0", "Resolved": "0"})

    def test_time_range_hides_older_alerts(self):
        self.add_attack(1, "192.0.2.1", user="recent-user")
        self.add_attack(72, "192.0.2.2", user="older-user")
        page = self.page()
        self.assertEqual(page.metric[0].value, "2")
        page.radio(key="time_range").set_value("24 hours").run()
        self.assertEqual(page.metric[0].value, "1")
        self.assertEqual(len(page.radio(key="alert_pick").options), 1)

    def test_only_the_selected_alert_shows_evidence_newest_first(self):
        self.add_attack(5, "192.0.2.2", user="older-user")
        self.add_attack(1, "192.0.2.1", user="recent-user")
        page = self.page()
        self.assertIn("recent-user", self.texts(page))
        self.assertNotIn("older-user", self.texts(page))
        picker = page.radio(key="alert_pick")
        picker.set_value(self.key_of("older-user")).run()
        self.assertIn("older-user", self.texts(page))
        self.assertNotIn("recent-user", self.texts(page))

    def key_of(self, user):
        return next(a["alert_key"] for a in self.storage.list_alerts()
                    if a["evidence"][0]["user"] == user)

    def test_refresh_keeps_selection_explanation_and_unsaved_status(self):
        self.add_attack(5, "192.0.2.2", user="older-user")
        page = self.page()
        page.radio(key="alert_pick").set_value(self.key_of("older-user")).run()
        next(b for b in page.button if b.label == "Explain with AI").click().run()
        page.selectbox[0].select("investigating").run()
        self.add_attack(0, "192.0.2.9", user="newcomer")  # arrives while looking
        page.run()
        self.assertEqual(page.metric[0].value, "2")
        self.assertIn("older-user", self.texts(page))
        self.assertIn("Summary: Five failures", self.texts(page))
        self.assertEqual(page.selectbox[0].value, "investigating")
        self.assertEqual(page.session_state["user"], "view-test")
        self.assertEqual(self.model.call_count, 1)

    def test_markup_in_a_username_stays_plain_text(self):
        user = "<img src=x onerror=alert(1)> **bold**"
        self.add_attack(1, "192.0.2.1", user=user)
        page = self.page()
        self.assertIn(user, self.texts(page))
        self.assertFalse(any("onerror" in m.value for m in page.markdown))
        self.assertNotIn("onerror", " ".join(page.radio(key="alert_pick").options))


if __name__ == "__main__":
    unittest.main()
