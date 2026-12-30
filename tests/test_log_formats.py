#!/usr/bin/env python3
"""ISO timestamps, lines without [pid], and malformed dates."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from ngo_shield.parser import parse_log_line
from ngo_shield.redact import Redactor
from ngo_shield.rules import get_rule_engine

FAILED = "host sshd[1]: Failed password for john from 192.0.2.10 port 5000 ssh2"
ACCEPTED = "host sshd[1]: Accepted password for john from 192.0.2.10 port 5000 ssh2"


def rule_ids(lines):
    records = [r for r in (parse_log_line(l, i) for i, l in enumerate(lines, 1)) if r]
    return [alert["rule_id"] for alert in get_rule_engine().detect_events(records)]


def iso(clock, message=FAILED, zone="+01:00"):
    return f"2026-12-29T{clock}.123456{zone} {message}"


class TestIsoTimestamps(unittest.TestCase):

    def test_iso_line_parses(self):
        record = parse_log_line(iso("10:00:00"), 1)
        self.assertEqual(record["event_type"], "authentication_failed")
        self.assertEqual(record["source_ip"], "192.0.2.10")

    def test_iso_attack_raises_both_auth_alerts(self):
        lines = [iso(f"10:00:0{i}") for i in range(5)] + [iso("10:01:00", ACCEPTED)]
        self.assertEqual(rule_ids(lines), ["AUTH-001", "AUTH-002"])

    def test_iso_slow_failures_do_not_alert(self):
        self.assertEqual(rule_ids([iso(f"10:{m:02d}:00") for m in (0, 3, 6, 9, 12)]), [])

    def test_different_offsets_are_compared_as_the_same_clock(self):
        # 10:00:0x+01:00 and 09:00:0x+00:00 are the same moments
        lines = [iso(f"10:00:0{i}") for i in range(3)]
        lines += [iso(f"09:00:0{i}", zone="+00:00") for i in range(3, 5)]
        self.assertEqual(rule_ids(lines), ["AUTH-001"])

    def test_mixed_formats_do_not_crash(self):
        lines = [f"Jan 15 10:00:00 {FAILED}", iso("10:00:01"), f"2026-12-29T10:00:02 {FAILED}"]
        self.assertEqual(rule_ids(lines), [])

    def test_impossible_dates_are_skipped(self):
        self.assertIsNone(parse_log_line(f"Jan 99 10:00:00 {FAILED}", 1))
        self.assertIsNone(parse_log_line(f"2026-13-01T10:00:00+01:00 {FAILED}", 1))

    def test_leap_day_parses(self):
        self.assertIsNotNone(parse_log_line(f"Feb 29 10:00:00 {FAILED}", 1))


class TestLinesWithoutPid(unittest.TestCase):

    def test_sudo_line_is_not_skipped(self):
        line = ("2026-12-29T10:00:00.000000+01:00 host sudo:     john : TTY=pts/0 ; "
                "PWD=/home/john ; USER=root ; COMMAND=/bin/ls")
        record = parse_log_line(line, 1)
        self.assertEqual(record["program"], "sudo")
        self.assertIsNone(record["pid"])

    def test_text_inside_a_sudo_command_raises_no_alert(self):
        line = ("Jan 15 10:00:00 host sudo:     john : TTY=pts/0 ; PWD=/tmp ; USER=root ; "
                "COMMAND=/bin/echo user eve added to group sudo")
        self.assertEqual(rule_ids([line]), [])


class TestSudoGrants(unittest.TestCase):

    def test_gpasswd_grant_alerts(self):
        line = "Jan 15 10:00:00 host gpasswd[1]: user john added by root to group sudo"
        self.assertEqual(rule_ids([line]), ["ACCT-001"])

    def test_other_groups_do_not_alert(self):
        for message in ("add 'john' to group 'docker'",
                        "user john added to group users",
                        "user john added by root to group sudoers-readonly",
                        "add 'john' to group 'sudo-logs'"):
            self.assertEqual(rule_ids([f"Jan 15 10:00:00 host usermod[1]: {message}"]), [], message)

    def test_gpasswd_username_is_redacted(self):
        line = "Jan 15 10:00:00 host gpasswd[1]: user john added by root to group sudo"
        safe = Redactor().redact_log_data_for_model(parse_log_line(line, 1))
        self.assertEqual(safe["user"], "USER_1")
        self.assertNotIn("john", str(safe))


if __name__ == "__main__":
    unittest.main()
