"""
sigma_matcher.py — a small, explicit matcher for a useful SUBSET of
Sigma's detection syntax: exact-match fields, lists-as-OR, and a
condition string combining named blocks with 'and'/'or'/'not'.
This is NOT a full Sigma engine, but the .yml files it reads are
still standard Sigma and would work with a real Sigma backend too.
"""
import yaml
from pathlib import Path
from typing import Dict, Any, List


def load_rule(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_rules(dir_path: Path) -> List[Dict[str, Any]]:
    return [load_rule(p) for p in sorted(Path(dir_path).glob("*.yml"))]


def _field_matches(event: Dict[str, Any], field: str, expected) -> bool:
    actual = event.get(field)
    if isinstance(expected, list):
        return actual in expected
    return actual == expected


def _block_matches(event: Dict[str, Any], block: Dict[str, Any]) -> bool:
    return all(_field_matches(event, field, expected) for field, expected in block.items())


def event_matches_rule(event: Dict[str, Any], rule: Dict[str, Any]) -> bool:
    detection = rule["detection"]
    condition_str = detection["condition"]

    block_results = {
        name: _block_matches(event, block)
        for name, block in detection.items()
        if name != "condition"
    }

    # Evaluate the condition string safely using only True/False values,
    # never eval()-ing anything derived from the event itself.
    safe_namespace = {**block_results, "and": "and", "or": "or", "not": "not"}
    try:
        return eval(condition_str, {"__builtins__": {}}, block_results)
    except NameError as exc:
        raise ValueError(f"Unknown block name in condition '{condition_str}': {exc}")


def match_events(events: List[Dict[str, Any]], rule: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [e for e in events if event_matches_rule(e, rule)]
