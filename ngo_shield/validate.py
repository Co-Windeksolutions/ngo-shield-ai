#!/usr/bin/env python3
"""
The single check for model output. Every check lives here.
"""

from typing import Any, List, Optional

CONFIDENCE_LEVELS = ("high", "low", "insufficient")
REQUIRED_FIELDS = ("summary", "cited_lines", "confidence", "next_steps")


def find_problem(data: Any, evidence_line_ids: List[int]) -> Optional[str]:
    """Return the first problem with a model answer, or None if it is valid."""
    if not isinstance(data, dict):
        return "Model response is not a JSON object"
    for field in REQUIRED_FIELDS:
        if field not in data:
            return f"Model response missing required field: {field}"
    if not isinstance(data["summary"], str) or not data["summary"].strip():
        return "Summary cannot be empty"
    if not isinstance(data["cited_lines"], list):
        return "cited_lines must be a list"
    if evidence_line_ids and not data["cited_lines"]:
        return "No lines cited"
    for line_id in data["cited_lines"]:
        if line_id not in evidence_line_ids:
            return f"Cited line {line_id} not in evidence"
    if data["confidence"] not in CONFIDENCE_LEVELS:
        return f"Invalid confidence level: {data['confidence']}"
    if not isinstance(data["next_steps"], list):
        return "next_steps must be a list"
    if not all(isinstance(step, str) for step in data["next_steps"]):
        return "All next_steps must be strings"
    return None


def validate_explanation(data: Any, evidence_line_ids: List[int]) -> bool:
    return find_problem(data, evidence_line_ids) is None
