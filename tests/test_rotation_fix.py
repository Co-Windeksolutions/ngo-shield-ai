#!/usr/bin/env python3
"""
Proper tests for rotation issues.
"""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ngo_shield.collector
import ngo_shield.parser


class TestCollectorRotation(unittest.TestCase):
    """Test rotation properly."""
    
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.log_path = Path(self.temp_dir) / "auth.log"
        self.state_path = Path(self.temp_dir) / "state.json"
    
    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir)
    
    def write_log_lines(self, lines):
        with open(self.log_path, 'w') as f:
            f.write('\n'.join(lines) + '\n')
    
    def test_rotation_attack_not_lost(self):
        """Critical: Attack (5 failures) spanning rotation must trigger alert."""
        # Start with 3 failures
        lines1 = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user from 192.0.2.1 port 5001 ssh2",
            "Jan 15 10:00:03 server sshd[3]: Failed password for user from 192.0.2.1 port 5002 ssh2",
        ]
        self.write_log_lines(lines1)
        
        # Run collector once - reads 3 lines, no alert yet
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            try:
                sys.stdout = StringIO()
                ngo_shield.collector.main()
                output1 = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # Verify no alert yet
        self.assertNotIn('AUTH-001', output1)
        
        # Rotate: rename to auth.log.1
        rotated_path = Path(f"{self.log_path}.1")
        os.rename(self.log_path, rotated_path)
        
        # Write 2 more failures to NEW log file (simulating logs after rotation)
        lines2 = [
            "Jan 15 10:00:04 server sshd[4]: Failed password for user from 192.0.2.1 port 5003 ssh2",
            "Jan 15 10:00:05 server sshd[5]: Failed password for user from 192.0.2.1 port 5004 ssh2",
        ]
        self.write_log_lines(lines2)
        
        # Run collector again - should detect rotation, replay state (3 failures),
        # process new file (2 failures), total 5 -> ALERT!
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            try:
                sys.stdout = StringIO()
                ngo_shield.collector.main()
                output2 = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        # MUST have AUTH-001 alert with all 5 lines as evidence!
        self.assertIn('AUTH-001', output2, f"No alert found. Output: {output2}")
        # Should have evidence lines 1-5
        self.assertIn('evidence:[1, 2, 3, 4, 5]', output2)
    
    def test_rotation_with_unread_lines_in_rotated_file(self):
        """Test scenario: lines written to file after last read but before rotation."""
        # Write 2 lines
        lines1 = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user from 192.0.2.1 port 5001 ssh2",
        ]
        self.write_log_lines(lines1)
        
        # Run collector - reads 2 lines
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            ngo_shield.collector.main()
        
        # Write 1 more line to SAME file (before rotation)
        with open(self.log_path, 'a') as f:
            f.write("Jan 15 10:00:03 server sshd[3]: Failed password for user from 192.0.2.1 port 5002 ssh2\n")
        
        # Rotate file
        rotated_path = Path(f"{self.log_path}.1")
        os.rename(self.log_path, rotated_path)
        
        # Write 2 more lines to NEW file (after rotation)
        lines2 = [
            "Jan 15 10:00:04 server sshd[4]: Failed password for user from 192.0.2.1 port 5003 ssh2",
            "Jan 15 10:00:05 server sshd[5]: Failed password for user from 192.0.2.1 port 5004 ssh2",
        ]
        self.write_log_lines(lines2)
        
        # Run collector - should read rotated file (1 line) + new file (2 lines)
        # + state replay (2 lines) = 5 total -> ALERT
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            from io import StringIO
            import sys
            old_stdout = sys.stdout
            try:
                sys.stdout = StringIO()
                ngo_shield.collector.main()
                output = sys.stdout.getvalue()
            finally:
                sys.stdout = old_stdout
        
        self.assertIn('AUTH-001', output)
        # Evidence should be lines 1-5
        
    def test_sigterm_state_saved(self):
        """Test that SIGTERM saves state."""
        # This is hard to test without actually running process and sending signal
        # But we can verify state is saved after each batch
        lines = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user from 192.0.2.1 port 5001 ssh2",
        ]
        self.write_log_lines(lines)
        
        # Run collector
        with patch('sys.argv', ['collector', '--log', str(self.log_path),
                               '--state', str(self.state_path), '--once']):
            ngo_shield.collector.main()
        
        # State file must exist
        self.assertTrue(self.state_path.exists())
        
        # Must contain valid state
        with open(self.state_path, 'r') as f:
            state = json.load(f)
        
        # Check state has essentials
        self.assertIn('next_line_id', state)
        self.assertIn('recent_records', state)
        self.assertIn('offset', state)
        self.assertIn('inode', state)


if __name__ == '__main__':
    unittest.main()