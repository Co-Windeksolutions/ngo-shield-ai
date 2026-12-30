#!/usr/bin/env python3
"""
Ollama LLM provider implementation.
"""

import json
import time
import urllib.request
from typing import Dict, List

from .base import LLMProvider, Explanation, ExplanationError, create_model_prompt
from ..validate import find_problem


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
                
            evidence_line_ids = [record['line_id'] for record in evidence]
            problem = find_problem(model_data, evidence_line_ids)
            if problem:
                raise ExplanationError(f"Model response failed validation: {problem}")

            return Explanation(
                summary=model_data['summary'],
                cited_lines=model_data['cited_lines'],
                confidence=model_data['confidence'],
                next_steps=model_data['next_steps'],
            )
                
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