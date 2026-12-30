#!/usr/bin/env python3
"""Tests for the synthetic log generator."""

import ipaddress
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from generate_logs import generate
from ngo_shield.parser import parse_log_line
from ngo_shield.rules import get_rule_engine

DOC_NETWORKS = [ipaddress.ip_network(n) for n in
                ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


class TestGenerator(unittest.TestCase):

    def test_same_seed_gives_same_lines(self):
        self.assertEqual(generate(42, 100), generate(42, 100))

    def test_different_seed_gives_different_lines(self):
        self.assertNotEqual(generate(1, 100), generate(2, 100))

    def test_every_line_parses(self):
        lines = generate(7, 300)
        self.assertTrue(lines)
        for i, line in enumerate(lines, 1):
            self.assertIsNotNone(parse_log_line(line, i), line)

    def test_only_documentation_ip_addresses(self):
        for line in generate(7, 300):
            for word in line.split():
                if word.count(".") == 3 and word.replace(".", "").isdigit():
                    address = ipaddress.ip_address(word)
                    self.assertTrue(any(address in net for net in DOC_NETWORKS), line)

    def test_covers_every_scenario_type(self):
        records = [parse_log_line(line, i) for i, line in enumerate(generate(7, 300), 1)]
        types = {record["event_type"] for record in records}
        self.assertIn("authentication_failed", types)
        self.assertIn("authentication_success", types)
        self.assertIn("account_change", types)

    def test_brute_force_scenarios_trigger_alerts(self):
        records = [parse_log_line(line, i) for i, line in enumerate(generate(7, 300), 1)]
        rule_ids = {alert["rule_id"] for alert in get_rule_engine().detect_events(records)}
        self.assertIn("AUTH-001", rule_ids)
        self.assertIn("AUTH-002", rule_ids)


if __name__ == "__main__":
    unittest.main(verbosity=2)
