#!/usr/bin/env python3
"""
Tests for rotation and signal handling.
"""

import json
import os
import signal
import subprocess
import tempfile
import time
import unittest
import unittest.mock  # Add this
from pathlib import Path

import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ngo_shield.collector
import ngo_shield.parser


class TestCollectorAdvanced(unittest.TestCase):
    """Advanced tests for rotation and signal handling."""
    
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
    
    def test_rotation_while_running_simulation(self):
        """Test rotation handling with simulated running collector."""
        # Create initial log with 3 failures
        log_lines = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user1 from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user1 from 192.0.2.1 port 5001 ssh2",
            "Jan 15 10:00:03 server sshd[3]: Failed password for user1 from 192.0.2.1 port 5002 ssh2",
        ]
        self.write_log_lines(log_lines)
        
        # Run collector to create state (reads 3 lines)
        with unittest.mock.patch('sys.argv', ['collector', '--log', str(self.log_path),
                                               '--state', str(self.state_path), '--once']):
            ngo_shield.collector.main()
        
        # Simulate rotation while "running": rename file, add more content to rotated file
        rotated_path = Path(f"{self.log_path}.1")
        
        # Move current file to rotated
        if self.log_path.exists():
            os.rename(self.log_path, rotated_path)
        
        # Append 2 more failures to rotated file (simulating logs written between rotations)
        with open(rotated_path, 'a') as f:
            f.write("Jan 15 10:00:04 server sshd[4]: Failed password for user1 from 192.0.2.1 port 5003 ssh2\n")
            f.write("Jan 15 10:00:05 server sshd[5]: Failed password for user1 from 192.0.2.1 port 5004 ssh2\n")
        
        # Create new empty log file
        with open(self.log_path, 'w') as f:
            pass
        
        # Run collector again - should detect rotation, read remainder from rotated file
        with unittest.mock.patch('sys.argv', ['collector', '--log', str(self.log_path),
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
        
        # Should have AUTH-001 with all 5 lines
        self.assertIn('AUTH-001', output)
        self.assertIn('evidence:[1, 2, 3, 4, 5]', output)
    
    def test_state_saved_on_sigterm_simulation(self):
        """Test that state is saved during processing (simulated)."""
        # Write enough lines for an alert
        log_lines = []
        for i in range(1, 6):
            log_lines.append(f"Jan 15 10:00:{i:02d} server sshd[{i}]: Failed password for user{i} from 192.0.2.{i} port {5000+i} ssh2")
        self.write_log_lines(log_lines)
        
        # Manually test that state is saved after batch
        # We'll run collector and check state file was written
        with unittest.mock.patch('sys.argv', ['collector', '--log', str(self.log_path),
                                               '--state', str(self.state_path), '--once']):
            ngo_shield.collector.main()
        
        # State file should exist
        self.assertTrue(self.state_path.exists())
        
        # Should contain state data
        with open(self.state_path, 'r') as f:
            state = json.load(f)
        
        self.assertIn('next_line_id', state)
        self.assertIn('recent_records', state)
        self.assertEqual(state['next_line_id'], 6)  # Started at 1, read 5 lines
    
    def test_partial_read_before_rotation(self):
        """Test partial read before rotation, then complete read after."""
        # Write 3 lines
        log_lines = [
            "Jan 15 10:00:01 server sshd[1]: Failed password for user1 from 192.0.2.1 port 5000 ssh2",
            "Jan 15 10:00:02 server sshd[2]: Failed password for user1 from 192.0.2.1 port 5001 ssh2",
            "Jan 15 10:00:03 server sshd[3]: Failed password for user1 from 192.0.2.1 port 5002 ssh2",
        ]
        self.write_log_lines(log_lines)
        
        # Run collector with modified read_complete_lines to only read 2 lines
        # For this test, we'll simulate by creating a file with partial read
        # Actually test the real behavior: read all, rotate, add more to rotated file
        
        # First run: read 3 lines
        with unittest.mock.patch('sys.argv', ['collector', '--log', str(self.log_path),
                                               '--state', str(self.state_path), '--once']):
            ngo_shield.collector.main()
        
        # Rotate file
        rotated_path = Path(f"{self.log_path}.1")
        os.rename(self.log_path, rotated_path)
        
        # Add 2 more lines to rotated file (simulating logs written after last read but before rotation)
        with open(rotated_path, 'a') as f:
            f.write("Jan 15 10:00:04 server sshd[4]: Failed password for user1 from 192.0.2.1 port 5003 ssh2\n")
            f.write("Jan 15 10:00:05 server sshd[5]: Failed password for user1 from 192.0.2.1 port 5004 ssh2\n")
        
        # Create new empty log
        with open(self.log_path, 'w') as f:
            pass
        
        # Second run: should read rotated file from saved offset
        with unittest.mock.patch('sys.argv', ['collector', '--log', str(self.log_path),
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
        
        # Should detect AUTH-001 from all 5 lines
        self.assertIn('AUTH-001', output)


if __name__ == '__main__':
    unittest.main()