#!/usr/bin/env python3
"""ACCT-001 must fire when a user is created or added to the sudo group."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from ngo_shield.parser import parse_log_line
from ngo_shield.rules import get_rule_engine


def alerts_for(lines):
    records = [parse_log_line(line, i) for i, line in enumerate(lines, 1)]
    return get_rule_engine().detect_events(records)


class TestAccountEvents(unittest.TestCase):

    def test_user_created_triggers_acct001(self):
        alerts = alerts_for(["Jan 15 10:30:01 server useradd[1]: user testuser created"])
        self.assertEqual([a["rule_id"] for a in alerts], ["ACCT-001"])

    def test_sudo_group_triggers_acct001(self):
        alerts = alerts_for(["Jan 15 10:30:01 server usermod[1]: add 'temp' to group 'sudo'"])
        self.assertEqual([a["rule_id"] for a in alerts], ["ACCT-001"])

    def test_ordinary_message_does_not_trigger_acct001(self):
        self.assertEqual(alerts_for(["Jan 15 10:30:01 server cron[1]: (root) CMD (/usr/bin/x)"]), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
