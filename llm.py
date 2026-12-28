#!/usr/bin/env python3
"""
LLM interface for generating explanations of security alerts.
"""

import json
import time
import urllib.request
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
    
    def __init__(self, model_name: str = "llama3.2:3b", base_url: str = "http://localhost:11434", timeout: int = 120):
        """
        Initialize the Ollama provider.
        
        Args:
            model_name: Name of the Ollama model to use
            base_url: Base URL for the Ollama API
            timeout: Request timeout in seconds
        """
        self.model_name = model_name
        self.base_url = base_url
        self.timeout = timeout
        
    def generate_explanation(self, alert: Dict, evidence: List[Dict]) -> Explanation:
        """
        Generate explanation using Ollama API.
        
        Args:
            alert: The security alert
            evidence: Evidence records to include in explanation
            
        Returns:
            Explanation object
            
        Raises:
            ExplanationError: For any failure during explanation generation
        """
        try:
            # Build the prompt for the model
            prompt = create_model_prompt(alert, evidence)
            
            # Prepare the request body
            request_body = {
                "model": self.model_name,
                "prompt": prompt,
                "stream": False,
                "format": "json"
            }
            
            # Convert request body to JSON
            json_body = json.dumps(request_body).encode('utf-8')
            
            # Create request and set headers
            url = f"{self.base_url}/api/generate"
            req = urllib.request.Request(url, data=json_body)
            req.add_header('Content-Type', 'application/json')
            
            # Make the request with timeout
            with urllib.request.urlopen(req, timeout=self.timeout) as response:
                # Read the response
                response_data = response.read().decode('utf-8')
                
            # Parse the Ollama response  
            try:
                ollama_response = json.loads(response_data)
            except json.JSONDecodeError:
                raise ExplanationError("Ollama response is not valid JSON")
                
            # Extract the model's JSON response
            model_json_str = ollama_response.get('response', '')
            if not model_json_str:
                raise ExplanationError("Ollama response has no 'response' field")
                
            # Parse the model's JSON content
            try:
                model_data = json.loads(model_json_str)
            except json.JSONDecodeError:
                raise ExplanationError("Model's response is not valid JSON")
                
            # Validate the structure of model data
            if not isinstance(model_data, dict):
                raise ExplanationError("Model response is not a JSON object")
                
            # Check required fields  
            required_fields = ['summary', 'cited_lines', 'confidence', 'next_steps']
            for field in required_fields:
                if field not in model_data:
                    raise ExplanationError(f"Model response missing required field: {field}")
                    
            # Validate cited_lines field
            cited_lines = model_data['cited_lines']
            if not isinstance(cited_lines, list):
                raise ExplanationError("cited_lines must be a list")
                
            # Validate that all cited lines are in evidence
            evidence_line_ids = [record['line_id'] for record in evidence]
            for line_id in cited_lines:
                if line_id not in evidence_line_ids:
                    raise ExplanationError(f"Cited line {line_id} not in evidence")
                    
            # Validate confidence
            confidence = model_data['confidence']
            if confidence not in ["high", "low", "insufficient"]:
                raise ExplanationError(f"Invalid confidence level: {confidence}")
                
            # Validate summary is not empty
            if not model_data['summary'].strip():
                raise ExplanationError("Summary cannot be empty")
                
            # Validate next_steps field
            next_steps = model_data['next_steps'] 
            if not isinstance(next_steps, list):
                raise ExplanationError("next_steps must be a list")
                
            # Validate each next_step is a string
            for step in next_steps:
                if not isinstance(step, str):
                    raise ExplanationError("All next_steps must be strings")
                    
            # If we get here, validation passes
            explanation = Explanation(
                summary=model_data['summary'],
                cited_lines=cited_lines,
                confidence=confidence,
                next_steps=next_steps
            )
            
            # Final validation using validate function from validate module (passing dict not Explanation object)
            from validate import validate_explanation as validate_func
            if not validate_func(model_data, evidence_line_ids):
                raise ExplanationError("Model response failed validation")
                
            return explanation
                
        except urllib.error.HTTPError as e:
            # Handle HTTP errors (404, etc)
            raise ExplanationError(f"HTTP error from Ollama: {e.code} - {e.reason}")
        except urllib.error.URLError as e:
            # Handle network/connection errors (this comes after HTTPError since HTTPError inherits from URLError)
            raise ExplanationError(f"Network error connecting to Ollama: {str(e)}")
        except TimeoutError:
            # Handle timeout errors specifically
            raise ExplanationError("Timeout connecting to Ollama")
        except Exception as e:
            # Handle other exceptions
            raise ExplanationError(f"Error contacting Ollama: {str(e)}")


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