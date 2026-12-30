#!/usr/bin/env python3
"""app.py uses the real model by default and keeps alerts when it fails."""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app import load_sample_logs, process_logs
from ngo_shield.llm import ExplanationError, OllamaProvider


class TestApp(unittest.TestCase):

    def test_default_provider_is_ollama_and_gets_no_raw_values(self):
        with patch.object(OllamaProvider, "generate_explanation", return_value="ok") as model:
            results = process_logs(load_sample_logs())
        self.assertEqual(model.call_count, len(results["alerts"]))
        sent = repr([call.args for call in model.call_args_list])
        for value in ("john", "alice", "192.168.1.100", "10.0.0.5", "raw_text"):
            self.assertNotIn(value, sent)

    def test_alerts_survive_model_failure(self):
        with patch.object(OllamaProvider, "generate_explanation",
                          side_effect=ExplanationError("down")):
            results = process_logs(load_sample_logs())
        self.assertTrue(results["alerts"])
        self.assertEqual(len(results["explained_alerts"]), len(results["alerts"]))
        self.assertTrue(all(item["explanation"] is None for item in results["explained_alerts"]))


if __name__ == "__main__":
    unittest.main()
