#!/usr/bin/env python3
"""
Parser for system log entries.
Each line becomes a record with line ID, timestamp, host, event type, user, source IP and raw text.
"""

import hashlib
import re
from datetime import datetime
from typing import Dict, Optional, Tuple


# "Jan 15 10:30:15" (classic syslog) or "2026-12-29T10:00:00.000000+01:00" (ISO)
TIMESTAMP = (r"\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
             r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")

# timestamp host program[pid]: message   ([pid] is optional: sudo leaves it out)
LINE_PATTERN = re.compile(
    rf"^({TIMESTAMP})\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s+(.+)$")


def line_hash(raw_text: str) -> str:
    """A stable identity for one log line, the same after any restart."""
    return hashlib.sha256(raw_text.encode("utf-8")).hexdigest()


def parse_timestamp(text: str) -> Optional[datetime]:
    """Return the time written on a log line, or None if it is not a real time."""
    try:
        if text[0].isdigit():
            return datetime.fromisoformat(text)
        # Classic syslog has no year. 2000 is a leap year, so Feb 29 works.
        return datetime.strptime(f"2000 {text}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_log_line(line: str, line_id: int) -> Optional[Dict]:
    """
    Parse a single log line into a structured record.
    
    Args:
        line: Raw log line
        line_id: Line identifier
        
    Returns:
        Dictionary with parsed log data or None if malformed
    """
    match = LINE_PATTERN.match(line.strip())
    if not match:
        return None

    timestamp_str, host, program, pid, message = match.groups()
    timestamp = parse_timestamp(timestamp_str)
    if timestamp is None:  # for example "Jan 99": malformed, so skip it
        return None

    event_type, user, source_ip = extract_event_details(message)

    return {
        'line_id': line_id,
        'timestamp': timestamp,
        'host': host,
        'program': program,
        'pid': pid,  # None when the line has no [number]
        'event_type': event_type,
        'user': user,
        'source_ip': source_ip,
        'raw_text': line.strip()
    }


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
             or re.match(r"^add '(.+)' to group 'sudo'$", message)
             or re.match(r"^user (\S+) added (?:by \S+ )?to group sudo$", message))
    if match:
        return "account_change", match.group(1), ""

    event_type = "unknown"
    if message.startswith("Disconnected"):
        event_type = "disconnected"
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