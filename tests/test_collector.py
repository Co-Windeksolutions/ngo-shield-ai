#!/usr/bin/env python3
"""
Tests for the live log collector.
"""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

# Add project root to path
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ngo_shield.collector
import ngo_shield.parser


class TestCollector(unittest.TestCase):
    """Test the collector's basic functionality."""
    
    def setUp(self):
        """Create temporary files for testing."""
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "auth.log"
        self.state_path = Path(self.temp_dir) / "state.json"
    
    def tearDown(self):
        """Clean up temporary files."""
        import shutil
        shutil.rmtree(self.temp_dir)
    
    def write_log_lines(self, lines):
        """Write lines to the log file."""
        with open(self.log_path, 'w') as f:
            f.write('\n'.join(lines) + '\n')
    
    def test_new_lines_alert(self):
        """Test that new lines trigger alerts."""
        # Write initial log lines
        log_lines = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user1 from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user1 from 192.0.2.1 port 5001 ssh2",
            "Jan 15 10:00:03 server sshd[3]: Failed password for user1 from 192.0.2.1 port 5002 ssh2",
            "Jan 15 10:00:04 server sshd[4]: Failed password for user1 from 192.0.2.1 port 5003 ssh2",
            "Jan 15 10:00:05 server sshd[5]: Failed password for user1 from 192.0.2.1 port 5004 ssh2",
        ]
        self.write_log_lines(log_lines)
        
        # Run collector once
        with patch('sys.argv', ['collector', '--log', str(self.log_path), 
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Should have AUTH-001 alert
        self.assertIn('AUTH-001', output)
        self.assertIn('evidence:[1, 2, 3, 4, 5]', output)
        # Should NOT contain sensitive info
        self.assertNotIn('user1', output)
        self.assertNotIn('192.0.2.1', output)
        
        # Run again - should print nothing (no new lines)
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output2 = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        self.assertEqual(output2.strip(), '')
    
    def test_restart_in_middle_of_burst(self):
        """Test restart during a burst."""
        # First 3 failures
        log_lines = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user1 from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user1 from 192.0.2.1 port 5001 ssh2",
            "Jan 15 10:00:03 server sshd[3]: Failed password for user1 from 192.0.2.1 port 5002 ssh2",
        ]
        self.write_log_lines(log_lines)
        
        # Run collector
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output1 = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Should not alert yet (need 5 failures)
        self.assertNotIn('AUTH-001', output1)
        
        # Add 2 more failures to same file
        with open(self.log_path, 'a') as f:
            f.write("Jan 15 10:00:04 server sshd[4]: Failed password for user1 from 192.0.2.1 port 5003 ssh2\n")
            f.write("Jan 15 10:00:05 server sshd[5]: Failed password for user1 from 192.0.2.1 port 5004 ssh2\n")
        
        # Run collector again (state should be preserved)
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output2 = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Now should have AUTH-001 with all 5 lines
        self.assertIn('AUTH-001', output2)
        self.assertIn('evidence:[1, 2, 3, 4, 5]', output2)
    
    def test_partial_line(self):
        """Test that partial lines are left for next read."""
        # Write a partial line (no newline)
        with open(self.log_path, 'w') as f:
            f.write("Jan 15 10:00:01 server sshd[1]: Failed password")
        
        # Run collector
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output1 = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Should not have processed anything (partial line)
        self.assertEqual(output1.strip(), '')
        
        # Complete the line
        with open(self.log_path, 'a') as f:
            f.write(" for user1 from 192.0.2.1 port 5000 ssh2\n")
        
        # Run again
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output2 = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Should process the complete line
        self.assertNotIn('AUTH-001', output2)  # Only 1 line, not enough for alert
        # But line should be counted toward next run
    
    def test_missing_file(self):
        """Test handling of missing log file."""
        # File doesn't exist yet
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Should not crash
        self.assertEqual(output.strip(), '')
    
    def test_truncation(self):
        """Test handling of file truncation."""
        # Write some content
        log_lines = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user1 from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user1 from 192.0.2.1 port 5001 ssh2",
        ]
        self.write_log_lines(log_lines)
        
        # Run collector to create state
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            ngo_shield.collector.main()
        
        # Truncate the file
        with open(self.log_path, 'w') as f:
            f.write("Jan 15 10:01:01 server sshd[10]: Failed password for user2 from 192.0.2.2 port 5000 ssh2\n")
        
        # Run collector again
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                ngo_shield.collector.main()
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Should handle truncation gracefully
        self.assertNotIn('AUTH-001', output)  # Not enough failures


if __name__ == '__main__':
    unittest.main()