#!/usr/bin/env python3
"""
Fake LLM provider for testing purposes.
"""

from typing import Dict, List

from .base import LLMProvider, Explanation


class FakeLLMProvider(LLMProvider):
    """Fake LLM provider for testing purposes."""
    
    def __init__(self):
        self.call_count = 0
        
    def generate_explanation(self, alert: Dict, evidence: List[Dict]) -> Explanation:
        """
        Generate a fake explanation for testing.
        
        Args:
            alert: The security alert
            evidence: Evidence records to include in explanation
            
        Returns:
            Explanation object
        """
        self.call_count += 1
        
        # Create a mock explanation
        summary = f"Generated explanation for rule {alert['rule_id']}: {alert['description']}"
        
        # Confidence depends on evidence
        confidence = "high" if len(evidence) > 0 else "insufficient"
        
        # Next steps based on rule type
        if alert['rule_id'] == 'AUTH-001':
            next_steps = ["Review failed login attempts", "Check if IP is from known malicious sources"]
        elif alert['rule_id'] == 'AUTH-002':
            next_steps = ["Investigate brute force attack", "Consider account lockdown", "Verify user identity"]
        else:
            next_steps = ["Review account changes", "Verify legitimacy of modifications"]
            
        return Explanation(
            summary=summary,
            cited_lines=[e['line_id'] if isinstance(e, dict) else e for e in evidence],
            confidence=confidence,
            next_steps=next_steps
        )