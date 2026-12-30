import unittest

from ngo_shield.parser import parse_log_line
from ngo_shield.rules import RuleEngine


def records(events):
    """events: list of (time, 'Failed' or 'Accepted')."""
    return [parse_log_line(
        f"Jan 15 {time} server sshd[1]: {result} password for john "
        f"from 192.0.2.10 port 5000 ssh2", number)
        for number, (time, result) in enumerate(events, 1)]


def run(events):
    return RuleEngine().detect_events(records(events))


def burst(count):
    return [(f"10:00:{second:02d}", "Failed") for second in range(count)]


class TestRules(unittest.TestCase):
    def test_auth001_alerts_once_with_all_evidence(self):
        alerts = run(burst(7))
        self.assertEqual([a['rule_id'] for a in alerts], ['AUTH-001'])
        self.assertEqual(alerts[0]['evidence'], [1, 2, 3, 4, 5, 6, 7])

    def test_auth001_ignores_four_failures(self):
        self.assertEqual(run(burst(4)), [])

    def test_auth001_ignores_slow_failures(self):
        self.assertEqual(run([(f"10:{m:02d}:00", "Failed") for m in (0, 3, 6, 9, 12)]), [])

    def test_auth002_alerts_on_success_after_failures(self):
        alerts = run(burst(5) + [("10:01:00", "Accepted")])
        self.assertEqual([a['rule_id'] for a in alerts], ['AUTH-001', 'AUTH-002'])
        self.assertEqual(alerts[1]['evidence'], [1, 2, 3, 4, 5, 6])

    def test_auth002_ignores_late_success(self):
        alerts = run(burst(5) + [("10:30:00", "Accepted")])
        self.assertEqual([a['rule_id'] for a in alerts], ['AUTH-001'])

    def test_alerts_contain_no_ip_or_user(self):
        text = str(run(burst(5) + [("10:01:00", "Accepted")]))
        self.assertNotIn('192.0.2.10', text)
        self.assertNotIn('john', text)


if __name__ == '__main__':
    unittest.main()
