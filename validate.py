#!/usr/bin/env python3
"""
Validation system for LLM outputs.
"""

import json
from typing import Dict, List, Any
from llm import Explanation


def validate_json_output(json_str: str) -> Dict[str, Any]:
    """
    Validate that output is valid JSON and conforms to expected structure.
    
    Args:
        json_str: Raw JSON string from LLM
        
    Returns:
        Parsed JSON dictionary
        
    Raises:
        ValueError: If JSON is invalid or doesn't match expected format
    """
    try:
        data = json.loads(json_str)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON: {str(e)}")
    
    # Check required fields
    required_fields = ['summary', 'cited_lines', 'confidence', 'next_steps']
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field: {field}")
    
    # Validate confidence levels
    if data['confidence'] not in ['high', 'low', 'insufficient']:
        raise ValueError(f"Invalid confidence level: {data['confidence']}")
    
    # Validate cited_lines is a list
    if not isinstance(data['cited_lines'], list):
        raise ValueError("cited_lines must be a list")
    
    # Validate next_steps is a list
    if not isinstance(data['next_steps'], list):
        raise ValueError("next_steps must be a list")
        
    return data


def validate_explanation_content(explanation: Explanation, evidence_line_ids: List[int]) -> bool:
    """
    Validate explanation content against requirements.
    
    Args:
        explanation: The parsed explanation object
        evidence_line_ids: Line IDs that should have been cited
        
    Returns:
        True if valid, False otherwise
    """
    # Confidence should be one of the allowed values
    if explanation.confidence not in ['high', 'low', 'insufficient']:
        return False
        
    # Must cite lines if any were provided
    if evidence_line_ids and not explanation.cited_lines:
        return False
        
    # All cited line IDs should be in the evidence
    if explanation.cited_lines and not all(line_id in evidence_line_ids for line_id in explanation.cited_lines):
        return False
        
    # Summary should not be empty
    if not explanation.summary.strip():
        return False
        
    return True


def validate_json_structure(data: Dict[str, Any]) -> bool:
    """
    Validate that data has the correct structure for an explanation.
    
    Args:
        data: Dictionary with explanation data
        
    Returns:
        True if structure is correct, False otherwise
    """
    # Check for presence of required fields
    required_keys = ['summary', 'cited_lines', 'confidence', 'next_steps']
    for key in required_keys:
        if key not in data:
            return False
            
    # Validate types
    if not isinstance(data['summary'], str):
        return False
    if not isinstance(data['cited_lines'], list):
        return False
    if not isinstance(data['confidence'], str):
        return False
    if not isinstance(data['next_steps'], list):
        return False
        
    # Check confidence value
    if data['confidence'] not in ['high', 'low', 'insufficient']:
        return False
        
    return True


def validate_explanation(explanation_dict: Dict[str, Any], evidence_line_ids: List[int]) -> bool:
    """
    End-to-end validation of an explanation.
    
    Args:
        explanation_dict: Raw dictionary representation of explanation
        evidence_line_ids: List of expected evidence line IDs
        
    Returns:
        True if valid according to all criteria, False otherwise
    """
    # First validate JSON structure
    if not validate_json_structure(explanation_dict):
        return False
        
    # Create explanation object and validate content
    try:
        explanation = Explanation(
            summary=explanation_dict['summary'],
            cited_lines=explanation_dict['cited_lines'],
            confidence=explanation_dict['confidence'],
            next_steps=explanation_dict['next_steps']
        )
    except Exception:
        return False  # Dataclass creation failed due to bad data
        
    # Validate explanation content
    return validate_explanation_content(explanation, evidence_line_ids)