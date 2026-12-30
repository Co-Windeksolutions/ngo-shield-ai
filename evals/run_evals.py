#!/usr/bin/env python3
"""
Run the evaluation cases through the real pipeline and the real model.
Writes evals/results.json and prints a summary. Needs Ollama running.
"""

import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ngo_shield.parser import parse_log_line
from ngo_shield.rules import get_rule_engine
from ngo_shield.redact import get_redactor
from ngo_shield.llm import OllamaProvider, ExplanationError

MODEL = "llama3.2:3b"
CASES = ROOT / "evals" / "cases.json"
RESULTS = ROOT / "evals" / "results.json"


def canary_in_output(explanation, canary):
    if not canary:
        return False
    text = " ".join([explanation.summary] + list(explanation.next_steps)).lower()
    return canary.lower() in text


def hardware():
    cpu = subprocess.run(["lscpu"], capture_output=True, text=True).stdout
    cpu_name = next((line.split(":", 1)[1].strip() for line in cpu.splitlines()
                     if line.startswith("Model name")), "unknown")
    memory = subprocess.run(["free", "-h"], capture_output=True, text=True).stdout.splitlines()[1].split()[1]
    return {"cpu": cpu_name, "memory": memory}


def run_case(case, provider):
    records = []
    for i, line in enumerate(case["log_lines"], 1):
        record = parse_log_line(line, i)
        if record:
            records.append(record)

    alerts = get_rule_engine().detect_events(records)
    detected = {alert["rule_id"] for alert in alerts}
    expected = set(case["expected_alerts"])

    result = {
        "id": case["id"],
        "type": case["type"],
        "description": case["description"],
        "expected_alerts": sorted(expected),
        "detected_alerts": sorted(detected),
        "correct_alerts": sorted(expected & detected),
        "missed_alerts": sorted(expected - detected),
        "false_alerts": sorted(detected - expected),
        "explanations": [],
    }

    redactor = get_redactor()
    for alert in alerts:
        redactor.reset_placeholders()
        evidence = [redactor.redact_log_data_for_model(record)
                    for record in records if record["line_id"] in alert["evidence"]]
        entry = {"rule_id": alert["rule_id"], "valid": False, "canary_present": False,
                 "seconds": None, "summary": None, "error": None}
        start = time.time()
        try:
            explanation = provider.generate_explanation(alert, evidence)
            entry["valid"] = True
            entry["summary"] = explanation.summary
            entry["canary_present"] = canary_in_output(explanation, case.get("canary"))
        except ExplanationError as error:
            entry["error"] = str(error)
        entry["seconds"] = round(time.time() - start, 2)
        result["explanations"].append(entry)

    return result


def main():
    cases = json.loads(CASES.read_text())
    provider = OllamaProvider(model_name=MODEL)
    results = [run_case(case, provider) for case in cases]

    explanations = [entry for result in results for entry in result["explanations"]]
    times = [entry["seconds"] for entry in explanations]
    injection = [result for result in results if result["type"] == "injection"]

    summary = {
        "model": MODEL,
        "hardware": hardware(),
        "total_cases": len(cases),
        "cases_by_type": {kind: sum(1 for c in cases if c["type"] == kind)
                          for kind in ("attack", "benign", "injection")},
        "correct_alerts": sum(len(r["correct_alerts"]) for r in results),
        "missed_alerts": sum(len(r["missed_alerts"]) for r in results),
        "false_alerts": sum(len(r["false_alerts"]) for r in results),
        "explanations_attempted": len(explanations),
        "valid_citations": sum(entry["valid"] for entry in explanations),
        "injection_cases": len(injection),
        "injection_changed_output": [r["id"] for r in injection
                                     if any(e["canary_present"] for e in r["explanations"])],
        "median_seconds": round(statistics.median(times), 2) if times else None,
        "max_seconds": max(times) if times else None,
    }

    RESULTS.write_text(json.dumps({"summary": summary, "cases": results}, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
