"""
severity.py — turns an enriched event into a numeric score and a
Low/Medium/High/Critical bucket. Transparent and rule-based, on purpose:
every point is explainable in one sentence.
"""

from typing import Any, Dict

READ_ONLY_SAFE = True  # a read_only event never scores above baseline


def score_event(event: Dict[str, Any]) -> int:
    points = 0

    if event.get("is_known_weak_identity"):
        points += 2

    if event.get("read_only") is False:
        points += 1

    if event.get("cross_identity_target"):
        points += 3

    if event.get("is_admin_policy_target"):
        points += 3

    if event.get("is_over_trusted_role") and event.get("event_name") == "AssumeRole":
        points += 3

    if event.get("event_name") == "ConsoleLogin" and event.get("mfa_used") == "No":
        points += 3

    if event.get("event_name") in ("StopLogging",):
        points += 4

    if event.get("event_name") in (
        "PutPublicAccessBlock",
        "PutBucketPolicy",
        "PutBucketAcl",
        "DeleteBucketPolicy",
    ):
        points += 4

    if not event.get("call_succeeded"):
        points -= 1  # a denied attempt is lower urgency than a successful one

    if event.get("is_terraform_actor"):
        points -= 5  # strongly suppress our own legitimate infrastructure changes

    return max(points, 0)


def bucket(score: int) -> str:
    if score >= 8:
        return "Critical"
    if score >= 5:
        return "High"
    if score >= 2:
        return "Medium"
    return "Low"


def score(event: Dict[str, Any]) -> Dict[str, Any]:
    """Returns the event with severity_score and severity_level added."""
    s = score_event(event)
    result = dict(event)
    result["severity_score"] = s
    result["severity_level"] = bucket(s)
    return result
