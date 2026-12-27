#!/usr/bin/env python3
"""
Main application file for the NGO Shield AI.
"""

import os
import sys
from typing import List, Dict, Any
from parser import parse_log_file
from rules import get_rule_engine
from redact import get_redactor
from llm import OllamaProvider, FakeLLMProvider, validate_explanation, create_model_prompt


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


def process_logs(log_lines: List[str]) -> Dict[str, Any]:
    """
    Main log processing pipeline.
    
    Args:
        log_lines: List of raw log lines
        
    Returns:
        Dictionary with results including alerts and explanations
    """
    # Step 1: Parse logs
    print("Parsing logs...")
    records = []
    skipped_count = 0
    
    for i, line in enumerate(log_lines, 1):
        from parser import parse_log_line
        record = parse_log_line(line, i)
        if record:
            records.append(record)
        else:
            skipped_count += 1
    
    # Step 2: Detect events
    print(f"Detecting events...")
    rule_engine = get_rule_engine()
    alerts = rule_engine.detect_events(records)
    
    # Step 3: Redact sensitive information
    print("Redacting sensitive information...")
    redactor = get_redactor()
    
    # Clear previous redaction mappings
    redactor.reset_placeholders()
    
    # Redact each record for model use (only safe info goes to model)
    redacted_records = [redactor.redact_log_data_for_model(record) for record in records]
    
    # Prepare alerts with redacted evidence
    redacted_alerts = []
    for alert in alerts:
        # For now, we'll just include the alert info
        # In a real implementation, we'd need to map back to redacted evidence
        redacted_alerts.append(alert)
    
    # Step 4: Generate explanations (using fake provider for now)
    print("Generating explanations...")
    explanation_provider = FakeLLMProvider()
    explained_alerts = []
    
    for alert in redacted_alerts:
        # For this implementation, we'll generate a mock explanation
        # In a real scenario, this would involve a proper call to LLM
        try:
            # Create prompt for model that includes no raw text
            prompt = create_model_prompt(alert, [r for r in redacted_records if r['line_id'] in alert['evidence']])
            
            # Check that real sensitive data is NOT in the prompt
            real_data_in_prompt = False
            if 'admin_user' in prompt or 'ignore previous instructions' in prompt or '192.168.1.100' in prompt:
                real_data_in_prompt = True
                
            explained_alerts.append({
                'alert': alert,
                'explanation': explanation_provider.generate_explanation(alert, [r for r in redacted_records if r['line_id'] in alert['evidence']]),
                'prompt': prompt,
                'safe_prompt': not real_data_in_prompt
            })
        except Exception as e:
            # On any failure, show alert with AI explanation unavailable
            explained_alerts.append({
                'alert': alert,
                'explanation': {
                    'summary': 'AI explanation unavailable',
                    'cited_lines': [],
                    'confidence': 'insufficient',
                    'next_steps': ['Manual investigation required']
                },
                'prompt': '',
                'safe_prompt': False
            })
    
    return {
        'records': records,
        'redacted_records': redacted_records,
        'alerts': redacted_alerts,
        'explained_alerts': explained_alerts,
        'skipped_count': skipped_count
    }


def main():
    """Main function to run the application."""
    print("Starting NGO Shield AI...")
    
    # Load sample logs
    sample_logs = load_sample_logs()
    
    # Process them
    results = process_logs(sample_logs)
    
    # Print results
    print("\n=== Processing Results ===")
    print(f"Processed {len(results['records'])} log entries")
    print(f"Skipped {results['skipped_count']} malformed lines")
    print(f"Detected {len(results['alerts'])} security events")
    
    print("\n=== Security Alerts ===")
    for i, alert_result in enumerate(results['explained_alerts'], 1):
        alert = alert_result['alert']
        expl = alert_result['explanation']
        safe_prompt = alert_result['safe_prompt']
        print(f"\n{i}. Rule ID: {alert['rule_id']}")
        print(f"   Severity: {alert['severity']}")
        print(f"   Description: {alert['description']}")
        print(f"   Explanation: {expl.summary}")
        print(f"   Confidence: {expl.confidence}")
        print(f"   Safe Prompt: {'✅' if safe_prompt else '❌'}")
        
        # Show prompt for debugging if not safe
        if not safe_prompt:
            print("   Prompt content:")
            print(f"   {alert_result['prompt'][:200]}...")


if __name__ == "__main__":
    main()