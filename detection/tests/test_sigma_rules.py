"""
test_sigma_rules.py — for every attack, confirms:
  1. the malicious fixture matches its OWN rule
  2. the benign near-miss does NOT match that rule
  3. a completely unrelated event matches NO rule at all
"""

import pytest

from sigma_matcher import event_matches_rule


def _rule_by_title_substring(all_rules, substring):
    matches = [r for r in all_rules if substring.lower() in r["title"].lower()]
    assert len(matches) == 1, (
        f"Expected exactly one rule matching '{substring}', found {len(matches)}"
    )
    return matches[0]


@pytest.mark.parametrize(
    "fixture_name,rule_title_substring",
    [
        ("attack1_malicious", "Access Key Created For Another User"),
        ("attack2_malicious", "Self Privilege Escalation"),
        ("attack3_malicious", "Role Assumed Through Over-Trusted"),
        ("attack4_malicious", "Console Login Without MFA"),
        ("attack5a_malicious", "CloudTrail Logging Stopped"),
        ("attack5b_malicious", "Public Access Protections Weakened"),
    ],
)
def test_malicious_fixture_matches_its_rule(request, all_rules, fixture_name, rule_title_substring):
    event = request.getfixturevalue(fixture_name)
    rule = _rule_by_title_substring(all_rules, rule_title_substring)
    assert event_matches_rule(event, rule) is True


@pytest.mark.parametrize(
    "fixture_name,rule_title_substring",
    [
        ("attack1_benign", "Access Key Created For Another User"),
        ("attack2_benign", "Self Privilege Escalation"),
        ("attack3_benign", "Role Assumed Through Over-Trusted"),
        ("attack4_benign", "Console Login Without MFA"),
        ("attack5a_benign", "CloudTrail Logging Stopped"),
        ("attack5b_benign", "Public Access Protections Weakened"),
    ],
)
def test_benign_fixture_does_not_match_its_rule(
    request, all_rules, fixture_name, rule_title_substring
):
    event = request.getfixturevalue(fixture_name)
    rule = _rule_by_title_substring(all_rules, rule_title_substring)
    assert event_matches_rule(event, rule) is False


def test_ordinary_event_matches_no_rule(ordinary_event, all_rules):
    for rule in all_rules:
        assert event_matches_rule(ordinary_event, rule) is False, (
            f"Ordinary event unexpectedly matched rule: {rule['title']}"
        )


def test_every_rule_has_falsepositives_documented(all_rules):
    for rule in all_rules:
        assert rule.get("falsepositives"), (
            f"Rule '{rule['title']}' has no falsepositives documented"
        )


def test_every_rule_has_attack_tag(all_rules):
    for rule in all_rules:
        tags = rule.get("tags", [])
        has_technique_tag = any(t.startswith("attack.t") for t in tags)
        assert has_technique_tag, f"Rule '{rule['title']}' has no attack.tXXXX technique tag"
