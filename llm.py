#!/usr/bin/env python3
"""
LLM interface for generating explanations of security alerts.
"""

import json
import time
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional
from dataclasses import dataclass


@dataclass
class Explanation:
    """Data class for LLM explanations."""
    summary: str
    cited_lines: List[int]
    confidence: str  # high, low, insufficient
    next_steps: List[str]


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""
    
    @abstractmethod
    def generate_explanation(self, alert: Dict, evidence: List[Dict]) -> Explanation:
        """
        Generate an explanation for an alert.
        
        Args:
            alert: The security alert
            evidence: Evidence records to include in explanation
            
        Returns:
            Explanation object
        """
        pass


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


class OllamaProvider(LLMProvider):
    """Ollama LLM provider."""
    
    def __init__(self, model_name: str = "llama3"):
        """
        Initialize the Ollama provider.
        
        Args:
            model_name: Name of the Ollama model to use
        """
        self.model_name = model_name
        self.timeout = 30  # seconds
        
    def generate_explanation(self, alert: Dict, evidence: List[Dict]) -> Explanation:
        """
        Generate explanation using Ollama API.
        
        Args:
            alert: The security alert
            evidence: Evidence records to include in explanation
            
        Returns:
            Explanation object, or raises exception on failure
        """
        try:
            # In a real implementation, this would make an HTTP call to Ollama
            # For now, we'll simulate with a mock response
            time.sleep(0.1)  # Simulate API delay
            
            # Mock explanation based on rule
            summary = f"Ollama analysis for rule {alert['rule_id']}: {alert['description']}"
            
            # For demonstration purposes, we'll return a typical response
            return Explanation(
                summary=summary,
                cited_lines=[],
                confidence="high",
                next_steps=["Investigate further", "Monitor for similar events"]
            )
            
        except Exception as e:
            # In practice, we might want more specific error handling
            raise Exception(f"Failed to generate explanation: {str(e)}")


def validate_explanation(explanation: Explanation, evidence_line_ids: List[int]) -> bool:
    """
    Validate that an explanation meets the requirements.
    
    Args:
        explanation: The explanation to validate
        evidence_line_ids: List of evidence line IDs that were provided
        
    Returns:
        True if valid, False otherwise
    """
    # Must have a valid confidence level
    if explanation.confidence not in ["high", "low", "insufficient"]:
        return False
        
    # Must cite at least one line if we provided any evidence
    if evidence_line_ids and not explanation.cited_lines:
        return False
        
    # All cited lines should be from the evidence
    if explanation.cited_lines and not all(line_id in evidence_line_ids for line_id in explanation.cited_lines):
        return False
        
    return True


def create_model_prompt(alert: Dict, evidence_records: List[Dict]) -> str:
    """
    Create a prompt for the LLM to explain the alert.
    Uses only safe information: no raw text to prevent prompt injection.
    
    Args:
        alert: The security alert
        evidence_records: The records of evidence (safe information only)
        
    Returns:
        Formatted prompt string
    """
    prompt = f"""You are analyzing a security alert.
Rule ID: {alert['rule_id']}
Severity: {alert['severity']}
Description: {alert['description']}

Evidence records (no raw text to prevent prompt injection):
"""
    
    for i, record in enumerate(evidence_records, 1):
        prompt += f"{i}. Line {record['line_id']} - "
        prompt += f"[{record['timestamp']}] "
        prompt += f"{record['event_type']} - "
        prompt += f"User: {record['user']} - "
        prompt += f"IP: {record['source_ip']}\n"
    
    prompt += """

Please provide an explanation following this JSON format:
{
  "summary": "Brief explanation of the situation",
  "cited_lines": [line_numbers_cited_in_summary],
  "confidence": "high|low|insufficient",
  "next_steps": ["step1", "step2", "..."]
}
"""
    
    return prompt