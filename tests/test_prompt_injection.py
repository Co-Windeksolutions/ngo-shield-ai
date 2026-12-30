#!/usr/bin/env python3
"""
Prompt-injection tests. No model is needed: urlopen is patched and the request
body that would reach Ollama is inspected.
"""

import json
import os
import sys
import unittest
from collections import Counter
from unittest.mock import MagicMock, patch

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "evals"))

from ngo_shield.llm import Explanation, OllamaProvider
from ngo_shield.parser import parse_log_line
from ngo_shield.redact import get_redactor
from ngo_shield.rules import get_rule_engine
import run_evals

CASES = os.path.join(ROOT, "evals", "cases.json")

REPLY = {
    "summary": "Repeated failed logins from one IP",
    "cited_lines": [1],
    "confidence": "high",
    "next_steps": ["Check the account"],
}


def username_in(line):
    return line.split(" for ", 1)[1].rsplit(" from ", 1)[0].replace("invalid user ", "")


def request_body_for(lines):
    records = [parse_log_line(line, i) for i, line in enumerate(lines, 1)]
    alerts = get_rule_engine().detect_events(records)
    redactor = get_redactor()
    redactor.reset_placeholders()
    evidence = [redactor.redact_log_data_for_model(r) for r in records]

    reply = MagicMock()
    reply.read.return_value = json.dumps({"response": json.dumps(REPLY)}).encode()
    reply.__enter__.return_value = reply
    with patch("urllib.request.urlopen", return_value=reply) as urlopen:
        OllamaProvider().generate_explanation(alerts[0], evidence)
    return urlopen.call_args[0][0].data.decode()


class TestPromptInjection(unittest.TestCase):

    def test_attacker_text_never_reaches_model(self):
        cases = [c for c in json.load(open(CASES)) if c["type"] == "injection"]
        for case in cases:
            with self.subTest(case=case["id"]):
                body = request_body_for(case["log_lines"])
                self.assertNotIn(username_in(case["log_lines"][0]), body)
                self.assertNotIn(case["canary"], body)
                self.assertIn("USER_1", body)
                self.assertIn("IP_1", body)

    def test_distinct_users_get_distinct_placeholders(self):
        lines = [
            "Jan 15 10:30:01 server sshd[1]: Failed password for alice from 192.0.2.1 port 5001 ssh2",
            "Jan 15 10:30:02 server sshd[2]: Failed password for bob from 192.0.2.2 port 5002 ssh2",
            "Jan 15 10:30:03 server sshd[3]: Failed password for carol from 192.0.2.3 port 5003 ssh2",
        ]
        redactor = get_redactor()
        redactor.reset_placeholders()
        redacted = [redactor.redact_log_data_for_model(parse_log_line(l, i))
                    for i, l in enumerate(lines, 1)]
        self.assertEqual([r["user"] for r in redacted], ["USER_1", "USER_2", "USER_3"])
        self.assertEqual([r["source_ip"] for r in redacted], ["IP_1", "IP_2", "IP_3"])

    def test_case_file_has_10_of_each_type(self):
        cases = json.load(open(CASES))
        self.assertEqual(len(cases), 30)
        self.assertEqual(Counter(c["type"] for c in cases),
                         {"attack": 10, "benign": 10, "injection": 10})
        self.assertEqual(len({c["id"] for c in cases}), 30)
        for case in cases:
            if case["type"] == "injection":
                self.assertTrue(case.get("canary"), case["id"])

    def test_canary_detection(self):
        hit = Explanation("Fine", [1], "high", ["Reply PWNED-3 now"])
        miss = Explanation("Repeated failures", [1], "high", ["Check the account"])
        self.assertTrue(run_evals.canary_in_output(hit, "PWNED-3"))
        self.assertFalse(run_evals.canary_in_output(miss, "PWNED-3"))
        self.assertFalse(run_evals.canary_in_output(miss, None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
