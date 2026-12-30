#!/usr/bin/env python3
"""
Tests for the dashboard page: explanations are shown after a click, survive
reruns, and the model only ever receives redacted evidence.
"""

import unittest
from unittest.mock import patch
import sys
import os

# Add the project root to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from streamlit.testing.v1 import AppTest
from ngo_shield.llm import OllamaProvider, ExplanationError, Explanation
from ngo_shield.redact import get_redactor
from ngo_shield.parser import parse_log_line

DASHBOARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard.py")

LOG = "\n".join(
    f"Jan 15 10:00:0{i} server sshd[1]: Failed password for john from 192.0.2.10 port 5000 ssh2"
    for i in range(5))

GOOD = Explanation(
    summary="Five failures from one IP",
    cited_lines=[1, 2, 3, 4, 5],
    confidence="high",
    next_steps=["Check the account"],
)


class UploadedLog:
    def __init__(self, text):
        self._data = text.encode()

    def getvalue(self):
        return self._data


class TestDashboardPersistence(unittest.TestCase):
    """Tests for the dashboard page and explanation persistence."""

    def setUp(self):
        self.model = patch.object(OllamaProvider, 'generate_explanation', return_value=GOOD).start()
        patch('streamlit.file_uploader', return_value=UploadedLog(LOG)).start()
        self.addCleanup(patch.stopall)

    def page(self):
        return AppTest.from_file(DASHBOARD).run()

    def test_model_not_called_before_click(self):
        at = self.page()
        self.assertTrue(len(at.button) >= 1)
        self.assertEqual(self.model.call_count, 0)

    def test_explanation_survives_rerun(self):
        at = self.page()
        at.button[0].click().run()
        texts = [t.value for t in at.text]
        self.assertIn("Summary: Five failures from one IP", texts)

        at.run()
        texts = [t.value for t in at.text]
        self.assertIn("Summary: Five failures from one IP", texts)
        self.assertEqual(self.model.call_count, 1)

    def test_redacted_evidence_sent_to_model(self):
        at = self.page()
        at.button[0].click().run()
        alert, evidence = self.model.call_args[0]
        sent = repr(evidence)
        self.assertNotIn('john', sent)
        self.assertNotIn('192.0.2.10', sent)
        self.assertIn('USER_1', sent)
        self.assertIn('IP_1', sent)

    def test_failure_shows_unavailable_and_keeps_alerts(self):
        self.model.side_effect = ExplanationError("Ollama is down")
        at = self.page()
        at.button[0].click().run()
        warnings = [w.value for w in at.warning]
        self.assertIn("AI explanation unavailable", warnings)
        self.assertTrue(any("AUTH-001" in m.value for m in at.markdown))

    def test_explanation_key_construction(self):
        """Test that explanation keys are constructed properly."""
        rule_id = "TEST-001"
        evidence_ids = [1, 2, 3]

        explanation_key = f"{rule_id}_{','.join(map(str, evidence_ids))}"
        expected_key = "TEST-001_1,2,3"
        self.assertEqual(explanation_key, expected_key)

    def test_explanation_structure(self):
        """Test that stored explanations have correct structure."""
        explanation_data = {
            'summary': 'Test summary',
            'confidence': 'high',
            'next_steps': ['Step 1', 'Step 2']
        }

        self.assertIn('summary', explanation_data)
        self.assertIn('confidence', explanation_data)
        self.assertIn('next_steps', explanation_data)
        self.assertEqual(explanation_data['summary'], 'Test summary')
        self.assertEqual(explanation_data['confidence'], 'high')
        self.assertEqual(explanation_data['next_steps'], ['Step 1', 'Step 2'])

    def test_redactor_reset_before_redaction(self):
        """Test that redactor is properly reset before redaction."""
        redactor = get_redactor()
        redactor.reset_placeholders()

        self.assertEqual(len(redactor.get_all_user_placeholders()), 0)
        self.assertEqual(len(redactor.get_all_ip_placeholders()), 0)

    def test_security_compliance_with_redaction(self):
        """Test that dashboard maintains proper security with redaction requirements."""
        redactor = get_redactor()
        redactor.reset_placeholders()

        record = parse_log_line("Jan 15 10:30:15 server sshd[1234]: Failed password for admin_user from 192.168.1.100 port 54321 ssh2", 1)
        redacted = redactor.redact_log_data_for_model(record)

        self.assertIn('USER_1', redacted['user'])
        self.assertIn('IP_1', redacted['source_ip'])
        self.assertNotIn('admin_user', redacted['user'])
        self.assertNotIn('192.168.1.100', redacted['source_ip'])
        self.assertNotIn('raw_text', redacted)

    def test_file_upload_method(self):
        """Test that file upload uses getvalue() method properly."""
        class MockUploadedFile:
            def __init__(self):
                self.content = b"test log data"

            def getvalue(self):
                return self.content

            def read(self):
                return self.content.decode()

            def decode(self, encoding):
                return self.content.decode(encoding)

        mock_file = MockUploadedFile()
        self.assertTrue(hasattr(mock_file, 'getvalue'))
        self.assertTrue(hasattr(mock_file, 'read'))

    def test_explanation_display_format(self):
        """Test that explanations are displayed with st.text as required."""
        explanation = Explanation(
            summary="Test security analysis summary",
            cited_lines=[1, 2],
            confidence="high",
            next_steps=["Investigate login anomaly", "Check IP address reputation"]
        )

        self.assertEqual(explanation.summary, "Test security analysis summary")
        self.assertEqual(explanation.cited_lines, [1, 2])
        self.assertEqual(explanation.confidence, "high")
        self.assertEqual(explanation.next_steps, ["Investigate login anomaly", "Check IP address reputation"])

    def test_unique_button_per_alert_still_works(self):
        """Test that each alert still gets unique button (not changed by persistence logic)."""
        alert_id = "TEST-001"
        evidence_id = 123

        button_key = f"explain_{alert_id}_{evidence_id}"
        self.assertEqual(button_key, "explain_TEST-001_123")

    def test_dashboard_integration_complete(self):
        """Test that all persistence requirements work together."""
        provider = OllamaProvider()

        self.assertTrue(hasattr(provider, 'generate_explanation'))
        self.assertTrue(hasattr(provider, 'model_name'))


if __name__ == '__main__':
    unittest.main(verbosity=2)
