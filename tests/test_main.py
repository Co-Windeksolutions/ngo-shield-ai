#!/usr/bin/env python3
"""
Test suite for the NGO Shield AI components.
"""

import unittest
from unittest.mock import patch
import sys
import os

# Add the project root to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ngo_shield.parser import parse_log_line, parse_log_file
from ngo_shield.rules import RuleEngine
from ngo_shield.redact import Redactor
from ngo_shield.llm import FakeLLMProvider, validate_explanation


class TestParser(unittest.TestCase):
    """Tests for the log parser module."""
    
    def test_simple_parse(self):
        """Test parsing a simple log line.""" 
        line = "Jan 15 10:30:15 server sshd[1234]: Failed password for john from 192.168.1.100 port 54321 ssh2"
        record = parse_log_line(line, 1)
        
        self.assertIsNotNone(record)
        self.assertEqual(record['line_id'], 1)
        self.assertEqual(record['event_type'], 'authentication_failed')
        self.assertEqual(record['user'], 'john')
        self.assertEqual(record['source_ip'], '192.168.1.100')
        
    def test_malformed_line(self):
        """Test handling of malformed lines."""
        line = "This is not a valid log line"
        record = parse_log_line(line, 1)
        
        self.assertIsNone(record)


class TestRuleEngine(unittest.TestCase):
    """Tests for the rule engine module."""
    
    def test_auth_failure_detection(self):
        """Test authentication failure detection."""
        engine = RuleEngine()
        
        # Create test records for failed logins
        records = [
            {'line_id': 1, 'event_type': 'authentication_failed', 'user': 'john', 'source_ip': '192.168.1.100', 'timestamp': 'Jan 15 10:30:15'},
            {'line_id': 2, 'event_type': 'authentication_failed', 'user': 'john', 'source_ip': '192.168.1.100', 'timestamp': 'Jan 15 10:30:16'},
            {'line_id': 3, 'event_type': 'authentication_failed', 'user': 'john', 'source_ip': '192.168.1.100', 'timestamp': 'Jan 15 10:30:17'},
            {'line_id': 4, 'event_type': 'authentication_failed', 'user': 'john', 'source_ip': '192.168.1.100', 'timestamp': 'Jan 15 10:30:18'},
            {'line_id': 5, 'event_type': 'authentication_failed', 'user': 'john', 'source_ip': '192.168.1.100', 'timestamp': 'Jan 15 10:30:19'},
        ]
        
        # Process records
        alerts = engine.detect_events(records)
        
        # Should have detected the AUTH-001 alert (5+ failed logins)
        found_auth001 = any(alert['rule_id'] == 'AUTH-001' for alert in alerts)
        self.assertTrue(found_auth001)
        
    def test_auth_success_after_failures(self):
        """Test successful login after multiple failures."""
        engine = RuleEngine()
        
        # First, add 5 failed attempts
        failed_records = [
            {'line_id': 1, 'event_type': 'authentication_failed', 'user': 'alice', 'source_ip': '10.0.0.5', 'timestamp': 'Jan 15 10:30:15'},
            {'line_id': 2, 'event_type': 'authentication_failed', 'user': 'alice', 'source_ip': '10.0.0.5', 'timestamp': 'Jan 15 10:30:16'},
            {'line_id': 3, 'event_type': 'authentication_failed', 'user': 'alice', 'source_ip': '10.0.0.5', 'timestamp': 'Jan 15 10:30:17'},
            {'line_id': 4, 'event_type': 'authentication_failed', 'user': 'alice', 'source_ip': '10.0.0.5', 'timestamp': 'Jan 15 10:30:18'},
            {'line_id': 5, 'event_type': 'authentication_failed', 'user': 'alice', 'source_ip': '10.0.0.5', 'timestamp': 'Jan 15 10:30:19'},
        ]
        
        # Process failed attempts
        engine.detect_events(failed_records)
        
        # Now add a successful login that should trigger the rule
        success_record = {
            'line_id': 6, 'event_type': 'authentication_success', 'user': 'alice', 'source_ip': '10.0.0.5', 'timestamp': 'Jan 15 10:30:20'
        }
        
        alerts = engine.detect_events([success_record])
        
        # Should have detected the AUTH-002 alert
        found_auth002 = any(alert['rule_id'] == 'AUTH-002' for alert in alerts)
        self.assertTrue(found_auth002)


class TestRedactor(unittest.TestCase):
    """Tests for the redaction module."""

    def test_redaction_consistency(self):
        redactor = Redactor()
        user1 = redactor.get_placeholder_for_user("john")
        ip1 = redactor.get_placeholder_for_ip("192.168.1.100")

        self.assertEqual(user1, redactor.get_placeholder_for_user("john"))
        self.assertEqual(ip1, redactor.get_placeholder_for_ip("192.168.1.100"))
        self.assertNotEqual(user1, redactor.get_placeholder_for_user("alice"))
        self.assertNotEqual(ip1, redactor.get_placeholder_for_ip("10.0.0.1"))

    def test_redacted_record_has_no_sensitive_values(self):
        line = ("Jan 15 10:30:15 server sshd[1234]: Failed password for john "
                "from 192.168.1.100 port 12345 ssh2")
        safe = Redactor().redact_log_data_for_model(parse_log_line(line, 1))
        text = str(safe)

        self.assertIn("USER_1", text)
        self.assertIn("IP_1", text)
        self.assertNotIn("john", text)
        self.assertNotIn("192.168.1.100", text)


class TestLLM(unittest.TestCase):
    """Tests for the LLM integration."""
    
    def test_fake_llm_provider(self):
        """Test the fake LLM provider."""
        provider = FakeLLMProvider()
        
        # Test basic functionality
        alert = {
            'rule_id': 'AUTH-001',
            'severity': 'Medium',
            'description': '5+ failed logins'
        }
        
        evidence = [1, 2, 3]
        explanation = provider.generate_explanation(alert, evidence)
        
        self.assertIsInstance(explanation, object)
        self.assertTrue(hasattr(explanation, 'summary'))
        self.assertTrue(hasattr(explanation, 'cited_lines'))
        self.assertTrue(hasattr(explanation, 'confidence'))
        self.assertTrue(hasattr(explanation, 'next_steps'))
        

class TestValidation(unittest.TestCase):
    """Tests for the validation functions."""
    
    def test_explanation_validation(self):
        """Test explanation validation."""
        provider = FakeLLMProvider()
        
        alert = {
            'rule_id': 'AUTH-001',
            'severity': 'Medium', 
            'description': '5+ failed logins'
        }
        
        evidence = [1, 2, 3]
        explanation = provider.generate_explanation(alert, evidence)
        
        # Validation should pass
        is_valid = validate_explanation(explanation, evidence)
        self.assertTrue(is_valid)


if __name__ == '__main__':
    # Run the tests
    unittest.main(verbosity=2)