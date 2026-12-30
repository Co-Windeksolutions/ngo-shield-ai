"""
LLM module for generating explanations of security alerts.
"""

from .base import Explanation, ExplanationError, LLMProvider, create_model_prompt, validate_explanation
from .ollama import OllamaProvider
from .fake import FakeLLMProvider

__all__ = [
    'Explanation',
    'ExplanationError',
    'LLMProvider',
    'create_model_prompt',
    'validate_explanation',
    'OllamaProvider',
    'FakeLLMProvider',
]