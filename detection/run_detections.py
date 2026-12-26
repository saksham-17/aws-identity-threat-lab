"""
run_detections.py — end-to-end CLI: parse local logs, enrich, score,
run every Sigma rule, and print a simple findings summary.
"""

import argparse
from pathlib import Path

from enrich import enrich
from parser import parse_directory
from severity import score
from sigma_matcher import load_rules, match_events


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--logs", default="sample_logs/raw", help="Directory of .json.gz CloudTrail logs"
    )
    ap.add_argument("--rules", default="sigma_rules", help="Directory of Sigma .yml rules")
    args = ap.parse_args()

    events = [score(enrich(e)) for e in parse_directory(Path(args.logs))]
    rules = load_rules(Path(args.rules))

    print(f"Parsed {len(events)} events from {args.logs}\n")

    total_hits = 0
    for rule in rules:
        hits = match_events(events, rule)
        total_hits += len(hits)
        print(f"[{rule.get('level', '?').upper():8}] {rule['title']}: {len(hits)} match(es)")
        for h in hits:
            print(
                f"    {h['event_time']}  actor={h['actor_name']:20} severity={h['severity_level']}"
            )

    print(f"\nTotal matches across all rules: {total_hits}")


if __name__ == "__main__":
    main()
