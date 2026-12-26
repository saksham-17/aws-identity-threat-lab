"""
parser.py — reads CloudTrail log files (.json.gz) and yields normalized
event dictionaries. No judgment about good/bad happens here: this file
only turns raw AWS JSON into a consistent shape.
"""

import gzip
import json
from pathlib import Path
from typing import Any, Dict, Iterator


def _get(d: Dict[str, Any], path: str, default=None):
    """Safely walk a dotted path through nested dicts, e.g. 'userIdentity.arn'."""
    cur = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def normalize_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Turn one raw CloudTrail record into our consistent, flat shape."""
    return {
        "event_time": raw.get("eventTime"),
        "event_name": raw.get("eventName"),
        "event_source": raw.get("eventSource"),
        "aws_region": raw.get("awsRegion"),
        "actor_arn": _get(raw, "userIdentity.arn"),
        "actor_type": _get(raw, "userIdentity.type"),
        "actor_username": _get(raw, "userIdentity.userName"),
        "access_key_id": _get(raw, "userIdentity.accessKeyId"),
        "source_ip": raw.get("sourceIPAddress"),
        "user_agent": raw.get("userAgent"),
        "error_code": raw.get("errorCode"),
        "read_only": raw.get("readOnly"),
        "request_parameters": raw.get("requestParameters") or {},
        "response_elements": raw.get("responseElements") or {},
        "additional_event_data": raw.get("additionalEventData") or {},
        "raw": raw,
    }


def parse_file(path: Path) -> Iterator[Dict[str, Any]]:
    """Read one .json.gz CloudTrail log file and yield normalized events."""
    with gzip.open(path, "rt", encoding="utf-8") as f:
        data = json.load(f)
    for record in data.get("Records", []):
        yield normalize_event(record)


def parse_directory(dir_path: Path) -> Iterator[Dict[str, Any]]:
    """Recursively parse every .json.gz file under a directory."""
    for path in sorted(Path(dir_path).rglob("*.json.gz")):
        yield from parse_file(path)
