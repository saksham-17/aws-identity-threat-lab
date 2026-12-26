import pytest

from enrich import enrich


def _minimal(**overrides):
    e = {
        "event_name": "DescribeInstances",
        "actor_arn": "arn:aws:iam::123456789012:user/someone",
        "actor_username": "someone",
        "access_key_id": "AKIAEXAMPLE000000",
        "user_agent": "aws-cli/2.17.0",
        "request_parameters": {},
        "additional_event_data": {},
        "error_code": None,
    }
    e.update(overrides)
    return e


@pytest.mark.parametrize(
    "key_id,expected",
    [
        ("AKIA1234567890", "long_term"),
        ("ASIA1234567890", "temporary"),
        ("", "none"),
    ],
)
def test_key_type_classification(key_id, expected):
    e = enrich(_minimal(access_key_id=key_id))
    assert e["key_type"] == expected


def test_known_weak_identity_flagged():
    e = enrich(_minimal(actor_username="hannah-helpdesk"))
    assert e["is_known_weak_identity"] is True


def test_unknown_identity_not_flagged():
    e = enrich(_minimal(actor_username="some-random-user"))
    assert e["is_known_weak_identity"] is False


def test_terraform_actor_detected_case_insensitively():
    e = enrich(_minimal(user_agent="aws-sdk-go/1.44.0 (Terraform/5.0.0)"))
    assert e["is_terraform_actor"] is True


def test_cross_identity_target_true_when_different():
    e = enrich(
        _minimal(
            actor_username="hannah-helpdesk",
            request_parameters={"userName": "alex-admin"},
        )
    )
    assert e["cross_identity_target"] is True


def test_cross_identity_target_false_when_same():
    e = enrich(
        _minimal(
            actor_username="hannah-helpdesk",
            request_parameters={"userName": "hannah-helpdesk"},
        )
    )
    assert e["cross_identity_target"] is False
