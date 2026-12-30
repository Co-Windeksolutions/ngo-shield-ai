#!/usr/bin/env python3
"""
Rules engine for detecting security events in logs.

Time windows are measured between the log events themselves, never against
the computer's clock. Alerts carry no usernames or IPs, because their
description is included in the model prompt.
"""

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, List

DEFAULT_CONFIG = {
    'auth_failures_threshold': 5,
    'auth_failures_time_window': 5,  # minutes
    'auth_success_after_failures_threshold': 5,
    'auth_success_after_failures_time_window': 10,  # minutes
}


def _event_time(record: Dict) -> datetime:
    value = record['timestamp']
    if isinstance(value, datetime):
        if value.tzinfo:  # compare all zoned times in UTC
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value
    return datetime.strptime(f"2000 {value}", "%Y %b %d %H:%M:%S")


class RuleEngine:
    """Detects AUTH-001, AUTH-002 and ACCT-001."""

    def __init__(self, config: Dict = None):
        self.config = {**DEFAULT_CONFIG, **(config or {})}
        self.failures = defaultdict(list)  # IP -> [(time, line_id)]
        self.open_bursts = {}              # IP -> AUTH-001 alert still growing
        self.alerts = []

    def detect_events(self, log_records: List[Dict]) -> List[Dict]:
        """Process records in time order. State is kept between calls."""
        self.alerts = []
        for record in sorted(log_records, key=_event_time):
            if record['event_type'] == 'authentication_failed':
                self._handle_failure(record)
            elif record['event_type'] == 'authentication_success':
                self._handle_success(record)
            elif record['event_type'] == 'account_change':
                self._alert('ACCT-001', 'Medium', 'Account modification detected',
                            [record['line_id']])
        return self.alerts

    def _recent(self, ip: str, now: datetime, minutes: int) -> List[int]:
        start = now - timedelta(minutes=minutes)
        return [line for time, line in self.failures[ip] if start <= time <= now]

    def _handle_failure(self, record: Dict):
        ip = record['source_ip']
        if not ip:
            return
        now = _event_time(record)
        self.failures[ip].append((now, record['line_id']))
        minutes = self.config['auth_failures_time_window']
        recent = self._recent(ip, now, minutes)

        if len(recent) < self.config['auth_failures_threshold']:
            self.open_bursts.pop(ip, None)
        elif ip in self.open_bursts:
            self.open_bursts[ip]['evidence'].append(record['line_id'])
        else:
            self.open_bursts[ip] = self._alert(
                'AUTH-001', 'Medium',
                f"{self.config['auth_failures_threshold']} or more failed logins "
                f"from one IP within {minutes} minutes",
                recent)

    def _handle_success(self, record: Dict):
        ip = record['source_ip']
        if not ip:
            return
        minutes = self.config['auth_success_after_failures_time_window']
        recent = self._recent(ip, _event_time(record), minutes)

        if len(recent) >= self.config['auth_success_after_failures_threshold']:
            self._alert(
                'AUTH-002', 'High',
                f"Successful login after repeated failures from one IP "
                f"within {minutes} minutes",
                recent + [record['line_id']])
            self.failures[ip].clear()
            self.open_bursts.pop(ip, None)

    def _alert(self, rule_id, severity, description, evidence) -> Dict:
        alert = {'rule_id': rule_id, 'severity': severity,
                 'description': description, 'evidence': list(evidence)}
        self.alerts.append(alert)
        return alert


def get_rule_engine(config: Dict = None) -> RuleEngine:
    """Return a new engine, so one run never carries over into the next."""
    return RuleEngine(config)
