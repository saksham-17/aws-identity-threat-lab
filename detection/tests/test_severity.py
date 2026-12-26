import pytest

from severity import bucket


@pytest.mark.parametrize(
    "score_value,expected_level",
    [
        (0, "Low"),
        (1, "Low"),
        (2, "Medium"),  # lower boundary of Medium
        (4, "Medium"),
        (5, "High"),  # lower boundary of High
        (7, "High"),
        (8, "Critical"),  # lower boundary of Critical
        (20, "Critical"),
    ],
)
def test_bucket_boundaries(score_value, expected_level):
    assert bucket(score_value) == expected_level


def test_terraform_actor_suppresses_score(attack2_malicious, attack2_benign):
    # The malicious version (real alice-dev escalation) should score
    # meaningfully higher than the Terraform-driven benign near-miss.
    assert attack2_malicious["severity_score"] > attack2_benign["severity_score"]
    assert attack2_benign["is_terraform_actor"] is True
