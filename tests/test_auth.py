"""PostgreSQL-backed authentication and dashboard gate tests."""

import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or ""
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL, reason="TEST_DATABASE_URL is required for PostgreSQL auth tests"
)

from ngo_shield.parser import parse_log_line
from ngo_shield.rules import RuleEngine
from ngo_shield.storage import Storage

PASSWORD = "correct horse battery staple"


def fail_line(second, user="sample-user", ip="192.0.2.30"):
    return (f"Jan 15 10:00:{second:02d} host sshd[1]: Failed password for {user} "
            f"from {ip} port 5000 ssh2\n")


def records_from(lines):
    records = []
    for line_id, line in enumerate(lines, 1):
        record = parse_log_line(line, line_id)
        if record:
            records.append(record)
    return records


class AuthPostgresTests(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.storage = Storage(TEST_DATABASE_URL)
        self.storage.apply_migrations()
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            users_table = connection.execute(
                "SELECT to_regclass('public.users')"
            ).fetchone()[0]
            if users_table:
                connection.execute("TRUNCATE users")
            connection.execute("TRUNCATE alert_status_history, alert_evidence, alerts, events")

    def add_sample_alert(self):
        lines = [fail_line(s) for s in range(5)]
        records = records_from(lines)
        self.storage.save_batch(records, RuleEngine().detect_events(records))

    def add_account(self, username="analyst"):
        from ngo_shield.auth import add_user
        add_user(TEST_DATABASE_URL, username, PASSWORD)

    def test_password_hash_has_random_salt_and_scrypt_parameters(self):
        from ngo_shield.auth import hash_password

        first = hash_password(PASSWORD)
        second = hash_password(PASSWORD)
        self.assertNotEqual(first, second)
        algorithm, n, r, p, salt, digest = first.split("$")
        self.assertEqual(algorithm, "scrypt")
        self.assertEqual((int(n), int(r), int(p)), (2**14, 8, 1))
        self.assertEqual(len(bytes.fromhex(salt)), 16)
        self.assertTrue(bytes.fromhex(digest))

    def test_database_stores_only_hash_not_plain_password(self):
        import psycopg
        from ngo_shield.auth import add_user

        add_user(TEST_DATABASE_URL, "analyst", PASSWORD)
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            row = connection.execute(
                "SELECT password_hash FROM users WHERE username = %s", ("analyst",)
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertNotIn(PASSWORD, row[0])
        self.assertTrue(row[0].startswith("scrypt$"))

    def test_login_accepts_right_password_and_rejects_wrong_or_unknown(self):
        from ngo_shield.auth import add_user, verify_login

        add_user(TEST_DATABASE_URL, "analyst", PASSWORD)
        self.assertTrue(verify_login(TEST_DATABASE_URL, "analyst", PASSWORD))
        self.assertFalse(verify_login(TEST_DATABASE_URL, "analyst", "wrong password"))
        self.assertFalse(verify_login(TEST_DATABASE_URL, "unknown-user", "wrong password"))

    def test_five_failures_lock_then_expiry_resets_count(self):
        import psycopg
        from ngo_shield.auth import add_user, verify_login

        add_user(TEST_DATABASE_URL, "analyst", PASSWORD)
        for _ in range(5):
            self.assertFalse(verify_login(TEST_DATABASE_URL, "analyst", "wrong password"))
        self.assertFalse(verify_login(TEST_DATABASE_URL, "analyst", PASSWORD))
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            row = connection.execute(
                "SELECT failed_attempts, locked_until FROM users WHERE username = %s",
                ("analyst",),
            ).fetchone()
            self.assertEqual(row[0], 5)
            self.assertIsNotNone(row[1])
            connection.execute(
                "UPDATE users SET locked_until = now() - interval '1 second' "
                "WHERE username = %s", ("analyst",)
            )
        self.assertTrue(verify_login(TEST_DATABASE_URL, "analyst", PASSWORD))
        with psycopg.connect(TEST_DATABASE_URL) as connection:
            row = connection.execute(
                "SELECT failed_attempts, locked_until FROM users WHERE username = %s",
                ("analyst",),
            ).fetchone()
        self.assertEqual(row, (0, None))

    def test_concurrent_failures_are_counted_without_lost_updates(self):
        from ngo_shield.auth import add_user, verify_login

        add_user(TEST_DATABASE_URL, "analyst", PASSWORD)
        with ThreadPoolExecutor(max_workers=5) as pool:
            outcomes = list(pool.map(
                lambda _: verify_login(TEST_DATABASE_URL, "analyst", "wrong password"),
                range(5),
            ))
        self.assertEqual(outcomes, [False] * 5)
        self.assertFalse(verify_login(TEST_DATABASE_URL, "analyst", PASSWORD))

    def test_short_password_is_rejected(self):
        from ngo_shield.auth import add_user

        with self.assertRaises(ValueError):
            add_user(TEST_DATABASE_URL, "analyst", "short")

    def test_dashboard_gates_saved_alerts_and_upload_until_login(self):
        from streamlit.testing.v1 import AppTest
        from ngo_shield.auth import add_user

        add_user(TEST_DATABASE_URL, "analyst", PASSWORD)
        self.add_sample_alert()
        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}):
            page = AppTest.from_file(str(ROOT / "dashboard.py")).run()
            self.assertFalse(page.file_uploader)
            self.assertFalse(any("Saved Security Alerts" in m.value for m in page.markdown))
            self.assertTrue(any(button.label == "Log in" for button in page.button))

            page.text_input[0].set_value("analyst")
            page.text_input[1].set_value(PASSWORD)
            page.form_submit_button[0].click().run()
            self.assertEqual(page.session_state["user"], "analyst")
            self.assertTrue(page.file_uploader)
            self.assertTrue(any("Saved Security Alerts" in element.value
                                for element in page.subheader))

    def test_logout_clears_user_and_saved_explanations(self):
        from streamlit.testing.v1 import AppTest
        from ngo_shield.auth import add_user

        add_user(TEST_DATABASE_URL, "analyst", PASSWORD)
        self.add_sample_alert()
        with patch.dict(os.environ, {"DATABASE_URL": TEST_DATABASE_URL}):
            page = AppTest.from_file(str(ROOT / "dashboard.py")).run()
            page.text_input[0].set_value("analyst")
            page.text_input[1].set_value(PASSWORD)
            page.form_submit_button[0].click().run()
            page.session_state["explanations"] = {"saved": "cached explanation"}
            next(button for button in page.button if button.label == "Log out").click().run()
        self.assertNotIn("user", page.session_state)
        self.assertEqual(page.session_state["explanations"], {})
        self.assertFalse(page.file_uploader)
        self.assertTrue(any(button.label == "Log in" for button in page.button))

    def test_database_down_shows_error_without_other_page_content(self):
        from streamlit.testing.v1 import AppTest

        with patch.dict(os.environ, {"DATABASE_URL": "postgresql://127.0.0.1:1/no_db"}):
            page = AppTest.from_file(str(ROOT / "dashboard.py")).run()
        self.assertTrue(page.error)
        self.assertFalse(page.title)
        self.assertFalse(page.file_uploader)
        self.assertFalse(page.text_input)
        self.assertFalse(page.button)
        self.assertFalse(any("Security Alerts" in m.value for m in page.markdown))

    def test_upload_demo_without_database_url_still_works(self):
        from streamlit.testing.v1 import AppTest
        from ngo_shield.llm import Explanation, OllamaProvider

        class UploadedLog:
            def getvalue(self):
                return "".join(fail_line(s) for s in range(5)).encode()

        with patch.dict(os.environ, {"DATABASE_URL": ""}), \
                patch("streamlit.file_uploader", return_value=UploadedLog()), \
                patch.object(
                    OllamaProvider,
                    "generate_explanation",
                    return_value=Explanation("Observed", [1], "high", ["Review"]),
                ):
            page = AppTest.from_file(str(ROOT / "dashboard.py")).run()
        self.assertTrue(any("AUTH-001" in markdown.value for markdown in page.markdown))
        self.assertFalse(any("Log in" == button.label for button in page.button))

    def test_user_data_never_enters_model_metadata(self):
        from dashboard import model_alert_for_explanation

        alert = {
            "rule_id": "AUTH-001",
            "severity": "Medium",
            "description": "Failed logins",
            "status": "new",
            "username": "analyst",
            "evidence": [{"raw_text": "secret log line"}],
        }
        sent = model_alert_for_explanation(alert)
        self.assertEqual(set(sent), {"rule_id", "severity", "description"})
        self.assertNotIn("analyst", repr(sent))
        self.assertNotIn("secret log line", repr(sent))


if __name__ == "__main__":
    unittest.main()
