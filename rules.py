#!/usr/bin/env python3
"""
Rules engine for detecting security events in logs.
"""

from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import List, Dict, Set
import re


class RuleEngine:
    """Main rule engine class for detecting security events."""
    
    def __init__(self, config: Dict = None):
        """
        Initialize the rule engine.
        
        Args:
            config: Configuration dictionary with threshold settings
        """
        self.config = config or {
            'auth_failures_threshold': 5,
            'auth_failures_time_window': 5,  # minutes
            'auth_success_after_failures_threshold': 5,
            'auth_success_after_failures_time_window': 10,  # minutes
        }
        
        # Store state for tracking events
        self.failed_attempts = defaultdict(deque)  # IP -> deque of timestamps
        self.success_after_failures = defaultdict(deque)  # IP -> deque of failure timestamps + success timestamp
        
        # Storage for tracking events that triggered alerts
        self.alerts = []
        
    def detect_events(self, log_records: List[Dict]) -> List[Dict]:
        """
        Detect security events in log records.
        
        Args:
            log_records: List of parsed log records
            
        Returns:
            List of detected alerts with evidence
        """
        self.alerts.clear()
        
        # Process each record
        for record in log_records:
            self._process_record(record)
            
        return self.alerts
    
    def _process_record(self, record: Dict):
        """Process a single log record."""
        if record['event_type'] == 'authentication_failed':
            self._handle_failed_auth(record)
        elif record['event_type'] == 'authentication_success':
            self._handle_successful_auth(record)
        elif record['event_type'] == 'account_change':
            self._handle_account_change(record)
    
    def _handle_failed_auth(self, record: Dict):
        """Handle failed authentication attempts."""
        ip = record['source_ip']
        timestamp = record['timestamp'] if isinstance(record['timestamp'], datetime) else datetime.now()
        
        if not ip:
            return
            
        # Add to failed attempts queue
        self.failed_attempts[ip].append(timestamp)
        
        # Remove old entries that are outside our time window
        self._cleanup_old_entries(self.failed_attempts[ip], 
                                self.config['auth_failures_time_window'])
        
        # Check if threshold is met
        if len(self.failed_attempts[ip]) >= self.config['auth_failures_threshold']:
            # Create alert for AUTH-001
            self._create_alert(
                rule_id='AUTH-001',
                severity='Medium',
                description=f'5 or more failed logins from {ip} within 5 minutes',
                evidence=[record['line_id']]
            )
    
    def _handle_successful_auth(self, record: Dict):
        """Handle successful authentication attempts."""
        ip = record['source_ip']
        timestamp = record['timestamp'] if isinstance(record['timestamp'], datetime) else datetime.now()
        
        if not ip:
            return
            
        # Check if this login came after failures
        failures = self.failed_attempts[ip]
        
        # Remove old failure entries
        self._cleanup_old_entries(failures, 
                                self.config['auth_success_after_failures_time_window'])
        
        if len(failures) >= self.config['auth_success_after_failures_threshold']:
            # Create alert for AUTH-002
            self._create_alert(
                rule_id='AUTH-002',
                severity='High',
                description=f'Successful login from {ip} after 5 or more failures within 10 minutes',
                evidence=[record['line_id']]
            )
            
            # Record this success to track it
            self.success_after_failures[ip].append(timestamp)
    
    def _handle_account_change(self, record: Dict):
        """Handle account creation or group membership changes."""
        # Create alert for ACCT-001
        self._create_alert(
            rule_id='ACCT-001',
            severity='Medium',
            description=f'Account modification detected',
            evidence=[record['line_id']]
        )
    
    def _cleanup_old_entries(self, queue: deque, time_window_minutes: int):
        """
        Remove entries older than the time window.
        
        Args:
            queue: Deque of timestamps
            time_window_minutes: Time window in minutes
        """
        cutoff_time = datetime.now() - timedelta(minutes=time_window_minutes)
        
        # Remove old entries from the left
        while queue and queue[0] < cutoff_time:
            queue.popleft()
    
    def _create_alert(self, rule_id: str, severity: str, description: str, evidence: List[int]):
        """
        Create and store an alert.
        
        Args:
            rule_id: The rule identifier
            severity: Severity level
            description: Description of the alert
            evidence: List of line IDs that triggered the alert
        """
        alert = {
            'rule_id': rule_id,
            'severity': severity,
            'description': description,
            'evidence': evidence
        }
        
        # Check if we already have an alert for this rule and same evidence
        # For now, we'll add duplicates to capture all instances
        self.alerts.append(alert)


# Global rule engine instance
_RULE_ENGINE = None


def get_rule_engine(config: Dict = None) -> RuleEngine:
    """
    Get or create a rule engine instance.
    
    Args:
        config: Configuration dictionary for the rule engine
        
    Returns:
        RuleEngine instance
    """
    global _RULE_ENGINE
    if _RULE_ENGINE is None:
        _RULE_ENGINE = RuleEngine(config)
    return _RULE_ENGINE