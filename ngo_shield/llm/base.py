#!/usr/bin/env python3
"""
Base classes and functions for LLM interface.
"""

import json
from dataclasses import asdict, dataclass
from typing import Dict, List, Any, Optional
from abc import ABC, abstractmethod

from ..validate import find_problem


@dataclass
class Explanation:
    """Data class for LLM explanations."""
    summary: str
    cited_lines: List[int]
    confidence: str  # high, low, insufficient
    next_steps: List[str]


class ExplanationError(Exception):
    """Custom exception for LLM explanation errors"""
    pass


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


def validate_explanation(explanation: Explanation, evidence_line_ids: List[int]) -> bool:
    return find_problem(asdict(explanation), evidence_line_ids) is None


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