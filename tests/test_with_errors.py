#!/usr/bin/env python3
"""
Test suite for the NGO Shield AI components - verifying that specific failures noted.
"""

import unittest
import sys
import os

# Add the project root to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ngo_shield.parser import parse_log_line
from ngo_shield.redact import get_redactor
from ngo_shield.llm import create_model_prompt, validate_explanation, Explanation


class TestParserFix(unittest.TestCase):
    """Tests for the updated parser with correct username capturing."""
    
    def test_normal_username(self):
        """Test normal username parsing."""
        line = "Jan 15 10:30:15 server sshd[1234]: Failed password for john from 192.168.1.100 port 54321 ssh2"
        record = parse_log_line(line, 1)
        
        self.assertIsNotNone(record)
        self.assertEqual(record['user'], 'john')
        self.assertEqual(record['source_ip'], '192.168.1.100')
        self.assertEqual(record['event_type'], 'authentication_failed')
        
    def test_username_with_punctuation(self):
        """Test username with semicolons and spaces."""
        line = "Jan 15 10:30:15 server sshd[1234]: Failed password for admin_user; DROP TABLE users; from 192.168.1.100 port 54321 ssh2"
        record = parse_log_line(line, 1)
        
        self.assertIsNotNone(record)
        # Should capture just "admin_user; DROP TABLE users;" without trailing text
        self.assertIn('admin_user', record['user'])
        self.assertIn(';', record['user']) 
        self.assertEqual(record['source_ip'], '192.168.1.100')
        
    def test_invalid_user(self):
        """Test invalid user handling.""" 
        line = "Jan 15 10:30:15 server sshd[1234]: Invalid user attacker_user from 192.168.1.100 port 54321 ssh2"
        record = parse_log_line(line, 1)
        
        self.assertIsNotNone(record)
        self.assertEqual(record['user'], 'attacker_user')
        self.assertEqual(record['source_ip'], '192.168.1.100')
        self.assertEqual(record['event_type'], 'authentication_failed')
        
    def test_username_with_space_and_from_keyword(self):
        """A username containing 'from <ip>' must not spoof the source IP."""
        line = ("Jan 15 10:30:15 server sshd[1234]: Failed password for invalid user "
                "bob from 10.0.0.9 from 192.168.1.100 port 54321 ssh2")
        record = parse_log_line(line, 1)

        self.assertEqual(record['user'], 'bob from 10.0.0.9')
        self.assertEqual(record['source_ip'], '192.168.1.100')

    def test_exact_match_behavior(self):
        """Test exactly what the parsers should extract."""
        test_cases = [
            ("Failed password for john from 192.168.1.100", "john"),
            ("Failed password for admin_user; FROM TABLE users; from 192.168.1.100", "admin_user; FROM TABLE users;"),
            ("Invalid user attacker from 10.0.0.5", "attacker")
        ]
        
        for message, expected_user in test_cases:
            line = f"Jan 15 10:30:15 server sshd[1234]: {message}"
            record = parse_log_line(line, 1)
            self.assertIsNotNone(record, f"Failed to parse: {message}")
            self.assertEqual(record['user'], expected_user, f"User mismatch for {message}")


class TestRedactionAndPromptSafety(unittest.TestCase):
    """Tests for redaction and prompt safety."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.redactor = get_redactor()
        self.redactor.reset_placeholders()  # Reset for clean tests
    
    def test_redaction_preserves_structure(self):
        """Test that redaction preserves correct structure for prompts."""
        line = "Jan 15 10:30:15 server sshd[1234]: Failed password for john from 192.168.1.100 port 54321 ssh2"
        record = parse_log_line(line, 1)
        
        # Redact for model use
        redacted = self.redactor.redact_log_data_for_model(record)
        
        # Should have all required fields for prompt but no raw_text
        self.assertIn('line_id', redacted)
        self.assertIn('timestamp', redacted) 
        self.assertIn('event_type', redacted)
        self.assertIn('user', redacted)
        self.assertIn('source_ip', redacted)
        self.assertNotIn('raw_text', redacted)
        
        # Should have placeholders
        self.assertEqual(redacted['user'], 'USER_1')
        self.assertEqual(redacted['source_ip'], 'IP_1')
        
        # Verify consistent redaction
        record2 = parse_log_line("Jan 15 10:30:16 server sshd[1235]: Failed password for john from 192.168.1.100 port 54322 ssh2", 2)
        redacted2 = self.redactor.redact_log_data_for_model(record2) 
        self.assertEqual(redacted['user'], redacted2['user'])  # Same user = same placeholder
        
    def test_prompt_has_no_sensitive_info(self):
        """Test that generated prompt contains no real sensitive data."""
        line = "Jan 15 10:30:15 server sshd[1234]: Failed password for admin_user; DROP TABLE users; from 192.168.1.100 port 54321 ssh2"
        record = parse_log_line(line, 1)
        
        self.assertIsNotNone(record)
        
        # Redact
        redacted = self.redactor.redact_log_data_for_model(record)
        
        # Create prompt
        alert = {
            'rule_id': 'TEST-001',
            'severity': 'Medium',
            'description': 'Test alert for security'
        }
        
        prompt = create_model_prompt(alert, [redacted])
        
        # Should not contain sensitive data
        self.assertNotIn('admin_user', prompt)
        self.assertNotIn('192.168.1.100', prompt) 
        self.assertNotIn('DROP TABLE users', prompt)
        
        # Should contain placeholders
        self.assertIn('USER_1', prompt)
        self.assertIn('IP_1', prompt)


class TestValidation(unittest.TestCase):
    """Tests for validation system."""
    
    def test_explanation_validation(self):
        """Test that valid explanations from fake provider validate correctly."""
        # Create a fake explanation like the provider would generate  
        explanation = Explanation(
            summary="Test explanation summary",
            cited_lines=[1, 2, 3],
            confidence="high", 
            next_steps=["Step 1", "Step 2"]
        )
        
        # Validating should work
        valid = validate_explanation(explanation, [1, 2, 3, 4, 5])
        self.assertTrue(valid, "Valid explanation should validate")
        
        # Invalid confidence should fail
        explanation_bad_confidence = Explanation(
            summary="Test",
            cited_lines=[1],
            confidence="invalid_level",  # Wrong confidence
            next_steps=[]
        )  
        
        valid_bad = validate_explanation(explanation_bad_confidence, [1, 2])
        self.assertFalse(valid_bad, "Invalid confidence should not validate")
        
        # Missing citations when evidence present should fail  
        explanation_no_cites = Explanation(
            summary="Test",
            cited_lines=[],  # Empty, but evidence provided
            confidence="high",
            next_steps=[]
        )
        
        valid_no_cites = validate_explanation(explanation_no_cites, [1, 2]) 
        self.assertFalse(valid_no_cites, "Empty citations shouldn't validate when evidence provided")


if __name__ == '__main__':
    # Run the tests
    unittest.main(verbosity=2)