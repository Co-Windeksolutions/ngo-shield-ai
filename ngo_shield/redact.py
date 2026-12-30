#!/usr/bin/env python3
"""
Redaction system to protect sensitive information in logs.
This implementation changes design per requirement: 
never send raw log text to the model. Build prompt only from line info + placeholders.
"""

import re
from typing import Dict, List, Set


class Redactor:
    """Class for redacting sensitive information from log data."""
    
    def __init__(self):
        """Initialize the redactor with placeholder mappings."""
        self.user_placeholders: Dict[str, str] = {}
        self.ip_placeholders: Dict[str, str] = {}
        self.next_user_id = 1
        self.next_ip_id = 1
        self.redacted_cache: Dict[str, str] = {}
    
    def get_placeholder_for_user(self, user: str) -> str:
        """
        Get or create placeholder for a user.
        
        Args:
            user: Original user name
            
        Returns:
            Placeholder string
        """
        if not user:
            return user
            
        # Check if we already have a mapping for this user
        if user in self.user_placeholders:
            return self.user_placeholders[user]
        
        # Create new placeholder
        placeholder = f"USER_{self.next_user_id}"
        self.user_placeholders[user] = placeholder
        self.next_user_id += 1
        return placeholder
    
    def get_placeholder_for_ip(self, ip: str) -> str:
        """
        Get or create placeholder for an IP address.
        
        Args:
            ip: Original IP address
            
        Returns:
            Placeholder string
        """
        if not ip:
            return ip
            
        # Check if we already have a mapping for this IP
        if ip in self.ip_placeholders:
            return self.ip_placeholders[ip]
        
        # Create new placeholder
        placeholder = f"IP_{self.next_ip_id}"
        self.ip_placeholders[ip] = placeholder
        self.next_ip_id += 1
        return placeholder
    
    def redact_log_data_for_model(self, log_record: dict) -> dict:
        """
        Redact sensitive information from a log record for use in model prompts.
        ONLY INCLUDE LINE INFO, TIMESTAMP, EVENT TYPE, AND PLACEHOLDER USER/IP.
        NEVER INCLUDE RAW TEXT TO PROTECT AGAINST PROMPT INJECTION.
        
        Args:
            log_record: The log record to redact
            
        Returns:
            Dictionary with only safe information for model prompting
        """
        # Extract only the information that should be sent to the model
        safe_record = {
            'line_id': log_record['line_id'],
            'timestamp': log_record['timestamp'],
            'host': log_record['host'],
            'program': log_record['program'], 
            'pid': log_record['pid'],
            'event_type': log_record['event_type'],
            # REPLACE ACTUAL USER WITH PLACEHOLDER
            'user': self.get_placeholder_for_user(log_record['user']),
            # REPLACE ACTUAL IP WITH PLACEHOLDER
            'source_ip': self.get_placeholder_for_ip(log_record['source_ip'])
            # NOTE: NO raw_text field included to prevent prompt injection
        }
        
        return safe_record
    
    def reset_placeholders(self):
        """Reset placeholder mappings for fresh processing."""
        self.user_placeholders.clear()
        self.ip_placeholders.clear()
        self.next_user_id = 1
        self.next_ip_id = 1
        self.redacted_cache.clear()
    
    def get_all_user_placeholders(self) -> Dict[str, str]:
        """Get all user placeholder mappings."""
        return self.user_placeholders.copy()
    
    def get_all_ip_placeholders(self) -> Dict[str, str]:
        """Get all IP placeholder mappings."""
        return self.ip_placeholders.copy()


# Global redactor instance
_REDACTOR = None


def get_redactor() -> Redactor:
    """
    Get or create a redactor instance.
    
    Returns:
        Redactor instance
    """
    global _REDACTOR
    if _REDACTOR is None:
        _REDACTOR = Redactor()
    return _REDACTOR