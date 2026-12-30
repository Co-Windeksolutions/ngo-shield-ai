#!/usr/bin/env python3
"""
Main application file for the NGO Shield AI.
"""

import os
from typing import List, Dict, Any
from ngo_shield.parser import parse_log_line
from ngo_shield.rules import get_rule_engine
from ngo_shield.redact import get_redactor
from ngo_shield.llm import OllamaProvider, LLMProvider, ExplanationError


def load_sample_logs() -> List[str]:
    """Load sample log data from the data directory."""
    # For now, we'll return some sample log entries
    # In a real implementation, this would read from files in the data/ directory
    
    sample_logs = [
        "Jan 15 10:30:15 server sshd[1234]: Failed password for john from 192.168.1.100 port 54321 ssh2",
        "Jan 15 10:30:16 server sshd[1235]: Failed password for john from 192.168.1.100 port 54322 ssh2",
        "Jan 15 10:30:17 server sshd[1236]: Failed password for john from 192.168.1.100 port 54323 ssh2",
        "Jan 15 10:30:18 server sshd[1237]: Failed password for john from 192.168.1.100 port 54324 ssh2",
        "Jan 15 10:30:19 server sshd[1238]: Failed password for john from 192.168.1.100 port 54325 ssh2",
        "Jan 15 10:30:20 server sshd[1239]: Accepted password for john from 192.168.1.100 port 54326 ssh2",
        "Jan 15 10:32:00 server sshd[1240]: Failed password for alice from 10.0.0.5 port 54327 ssh2",
        "Jan 15 10:32:01 server sshd[1241]: Failed password for alice from 10.0.0.5 port 54328 ssh2",
        "Jan 15 10:32:02 server sshd[1242]: Failed password for alice from 10.0.0.5 port 54329 ssh2",
        "Jan 15 10:32:03 server sshd[1243]: Failed password for alice from 10.0.0.5 port 54330 ssh2",
        "Jan 15 10:32:04 server sshd[1244]: Failed password for alice from 10.0.0.5 port 54331 ssh2",
        "Jan 15 10:32:05 server sshd[1245]: Accepted password for alice from 10.0.0.5 port 54332 ssh2",
        "Jan 15 10:33:00 server groupadd[1246]: user john added to group sudo",
        "Jan 15 10:34:00 server sudo[1247]: john : TTY=pts/0 ; PWD=/home/john ; USER=root ; COMMAND=/bin/ls"
    ]
    
    return sample_logs


def process_logs(log_lines: List[str], provider: LLMProvider = None) -> Dict[str, Any]:
    """
    Main log processing pipeline: parse, detect, redact, explain.

    Args:
        log_lines: List of raw log lines
        provider: Model to ask. Defaults to the local Ollama model.

    Returns:
        Dictionary with records, alerts and explanations. An explanation is
        None when the model is unavailable or its answer fails validation.
    """
    if provider is None:
        provider = OllamaProvider(base_url=os.environ.get("OLLAMA_URL", "http://localhost:11434"))

    records = []
    skipped_count = 0
    for i, line in enumerate(log_lines, 1):
        record = parse_log_line(line, i)
        if record:
            records.append(record)
        else:
            skipped_count += 1

    alerts = get_rule_engine().detect_events(records)

    redactor = get_redactor()
    explained_alerts = []
    for alert in alerts:
        # Only this alert's evidence, redacted, goes to the model
        redactor.reset_placeholders()
        evidence = [redactor.redact_log_data_for_model(record)
                    for record in records if record['line_id'] in alert['evidence']]
        try:
            explanation = provider.generate_explanation(alert, evidence)
        except ExplanationError:
            explanation = None
        explained_alerts.append({'alert': alert, 'explanation': explanation})

    return {
        'records': records,
        'alerts': alerts,
        'explained_alerts': explained_alerts,
        'skipped_count': skipped_count
    }


def main():
    """Main function to run the application."""
    print("Starting NGO Shield AI...")
    results = process_logs(load_sample_logs())

    print("\n=== Processing Results ===")
    print(f"Processed {len(results['records'])} log entries")
    print(f"Skipped {results['skipped_count']} malformed lines")
    print(f"Detected {len(results['alerts'])} security events")

    print("\n=== Security Alerts ===")
    for i, item in enumerate(results['explained_alerts'], 1):
        alert = item['alert']
        explanation = item['explanation']
        print(f"\n{i}. Rule ID: {alert['rule_id']}")
        print(f"   Severity: {alert['severity']}")
        print(f"   Description: {alert['description']}")
        print(f"   Evidence lines: {alert['evidence']}")
        if explanation is None:
            print("   AI explanation unavailable")
        else:
            print(f"   AI-generated explanation: {explanation.summary}")
            print(f"   Confidence: {explanation.confidence}")


if __name__ == "__main__":
    main()
