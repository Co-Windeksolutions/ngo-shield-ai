#!/usr/bin/env python3
"""
Parser for system log entries.
Each line becomes a record with line ID, timestamp, host, event type, user, source IP and raw text.
"""

import re
from datetime import datetime
from typing import Dict, Optional, Tuple


def parse_log_line(line: str, line_id: int) -> Optional[Dict]:
    """
    Parse a single log line into a structured record.
    
    Args:
        line: Raw log line
        line_id: Line identifier
        
    Returns:
        Dictionary with parsed log data or None if malformed
    """
    # Common log format pattern: timestamp host program[pid]: message
    # For auth.log, we might have various patterns
    patterns = [
        # Standard auth.log pattern
        r'^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+)\[(\d+)\]:\s+(.+)$',
        # Alternative pattern for syslog
        r'^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[\+\-]\d{4})\s+(\S+)\s+(\S+)\[(\d+)\]:\s+(.+)$'
    ]
    
    for pattern in patterns:
        match = re.match(pattern, line.strip())
        if match:
            timestamp_str, host, program, pid, message = match.groups()
            
            # Try to parse timestamp
            try:
                # Try common timestamp formats
                timestamp_formats = [
                    '%b %d %H:%M:%S',
                    '%Y-%m-%dT%H:%M:%S%z'
                ]
                timestamp = None
                for fmt in timestamp_formats:
                    try:
                        timestamp = datetime.strptime(timestamp_str, fmt)
                        break
                    except ValueError:
                        continue
                
                # If we couldn't parse, just keep as string
                if timestamp is None:
                    timestamp = timestamp_str
                    
            except Exception:
                timestamp = timestamp_str
            
            # Extract event type and user from message if possible
            event_type, user, source_ip = extract_event_details(message)
            
            return {
                'line_id': line_id,
                'timestamp': timestamp,
                'host': host,
                'program': program,
                'pid': pid,
                'event_type': event_type,
                'user': user,
                'source_ip': source_ip,
                'raw_text': line.strip()
            }
    
    # If no pattern matched, return None for malformed line
    return None


def extract_event_details(message: str) -> Tuple[str, str, str]:
    """
    Extract event type, user and source IP from a log message.

    Patterns are anchored to the start and end of the message. The username
    group is greedy, so the source IP is always the LAST "from <ip>", which
    sshd writes itself. Text inside a username cannot replace it.
    """
    ip = r"(\d{1,3}(?:\.\d{1,3}){3})"

    match = re.match(
        rf"^(Failed|Accepted) (?:password|publickey) for (?:invalid user )?(.*)"
        rf" from {ip}(?: port \d+(?: ssh2.*)?)?$", message)
    if match:
        result, user, source_ip = match.groups()
        event = "authentication_failed" if result == "Failed" else "authentication_success"
        return event, user, source_ip

    match = re.match(rf"^Invalid user (.*) from {ip}(?: port \d+(?: ssh2)?)?$", message)
    if match:
        return "authentication_failed", match.group(1), match.group(2)

    match = (re.match(r"^new user: name=([^,]+)", message)
             or re.match(r"^user (\S+) created$", message)
             or re.match(r"^add '(.+)' to group 'sudo'", message))
    if match:
        return "account_change", match.group(1), ""

    event_type = "unknown"
    if message.startswith("Disconnected"):
        event_type = "disconnected"
    elif "User added" in message or "added to group" in message:
        event_type = "account_change"
    elif "sudo" in message.lower() and "root" in message.lower():
        event_type = "sudo_access"

    addresses = re.findall(ip, message)
    return event_type, "", addresses[-1] if addresses else ""


def parse_log_file(file_path: str) -> Tuple[list, int]:
    """
    Parse entire log file.
    
    Args:
        file_path: Path to log file
        
    Returns:
        Tuple of (parsed_records, count_of_skipped_lines)
    """
    records = []
    skipped_count = 0
    
    with open(file_path, 'r') as f:
        for line_num, line in enumerate(f, 1):
            record = parse_log_line(line.strip(), line_num)
            if record:
                records.append(record)
            else:
                skipped_count += 1
    
    return records, skipped_count