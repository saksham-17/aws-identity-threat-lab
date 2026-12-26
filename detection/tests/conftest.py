"""
conftest.py — shared pytest fixtures: synthetic events shaped exactly
like our enriched/scored events, with no dependency on real AWS data.
Each "malicious" fixture mirrors a Day 3 attack; each "benign" fixture
changes exactly ONE field to turn it into a legitimate near-miss.
"""

import pytest

from enrich import enrich
from severity import score


def _base_event(**overrides):
    """A minimal normalized event; tests override only what they need."""
    event = {
        "event_time": "2026-12-23T10:00:00Z",
        "event_name": "DescribeInstances",
        "event_source": "ec2.amazonaws.com",
        "aws_region": "us-east-1",
        "actor_arn": "arn:aws:iam::123456789012:user/someone",
        "actor_type": "IAMUser",
        "actor_username": "someone",
        "access_key_id": "AKIAEXAMPLE000000",
        "source_ip": "203.0.113.5",
        "user_agent": "aws-cli/2.17.0",
        "error_code": None,
        "read_only": True,
        "request_parameters": {},
        "response_elements": {},
        "additional_event_data": {},
        "raw": {},
    }
    event.update(overrides)
    return event


# ---------- Attack 1: access key created for another user ----------


@pytest.fixture
def attack1_malicious():
    e = _base_event(
        event_name="CreateAccessKey",
        actor_arn="arn:aws:iam::123456789012:user/hannah-helpdesk",
        actor_username="hannah-helpdesk",
        access_key_id="AKIAHELPDESK00000",
        read_only=False,
        request_parameters={"userName": "alex-admin"},
    )
    return score(enrich(e))


@pytest.fixture
def attack1_benign():
    # Same shape, EXCEPT: target user equals actor (self key rotation).
    e = _base_event(
        event_name="CreateAccessKey",
        actor_arn="arn:aws:iam::123456789012:user/hannah-helpdesk",
        actor_username="hannah-helpdesk",
        access_key_id="AKIAHELPDESK00000",
        read_only=False,
        request_parameters={"userName": "hannah-helpdesk"},
    )
    return score(enrich(e))


# ---------- Attack 2: privilege escalation via policy attach ----------


@pytest.fixture
def attack2_malicious():
    e = _base_event(
        event_name="AttachUserPolicy",
        actor_arn="arn:aws:iam::123456789012:user/alice-dev",
        actor_username="alice-dev",
        access_key_id="AKIAALICEDEV00000",
        read_only=False,
        user_agent="aws-cli/2.17.0",
        request_parameters={
            "userName": "alice-dev",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
    )
    return score(enrich(e))


@pytest.fixture
def attack2_benign():
    # Same attach-admin-policy shape, EXCEPT: done by Terraform (legitimate build).
    e = _base_event(
        event_name="AttachUserPolicy",
        actor_arn="arn:aws:iam::123456789012:user/lab-admin",
        actor_username="lab-admin",
        access_key_id="AKIALABADMIN00000",
        read_only=False,
        user_agent="aws-sdk-go/1.44.0 (go1.21; terraform-provider-aws/5.0.0)",
        request_parameters={
            "userName": "alex-admin",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
    )
    return score(enrich(e))


# ---------- Attack 3: suspicious role assumption ----------


@pytest.fixture
def attack3_malicious():
    e = _base_event(
        event_name="AssumeRole",
        event_source="sts.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/omar-ops",
        actor_username="omar-ops",
        access_key_id="AKIAOMAROPS000000",
        read_only=False,
        request_parameters={"roleArn": "arn:aws:iam::123456789012:role/idlab-legacy-ops-role"},
    )
    return score(enrich(e))


@pytest.fixture
def attack3_benign():
    # Same AssumeRole shape, EXCEPT: targets the correctly-trusted role.
    e = _base_event(
        event_name="AssumeRole",
        event_source="sts.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/carol-analyst",
        actor_username="carol-analyst",
        access_key_id="AKIACAROLANALYST0",
        read_only=False,
        request_parameters={"roleArn": "arn:aws:iam::123456789012:role/idlab-readonly-role"},
    )
    return score(enrich(e))


# ---------- Attack 4: console login without MFA ----------


@pytest.fixture
def attack4_malicious():
    e = _base_event(
        event_name="ConsoleLogin",
        event_source="signin.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/carol-analyst",
        actor_username="carol-analyst",
        access_key_id="",
        read_only=False,
        additional_event_data={"MFAUsed": "No"},
        response_elements={"ConsoleLogin": "Success"},
    )
    return score(enrich(e))


@pytest.fixture
def attack4_benign():
    # Same ConsoleLogin shape, EXCEPT: MFA was used.
    e = _base_event(
        event_name="ConsoleLogin",
        event_source="signin.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/carol-analyst",
        actor_username="carol-analyst",
        access_key_id="",
        read_only=False,
        additional_event_data={"MFAUsed": "Yes"},
        response_elements={"ConsoleLogin": "Success"},
    )
    return score(enrich(e))


# ---------- Attack 5a: stop CloudTrail logging ----------


@pytest.fixture
def attack5a_malicious():
    e = _base_event(
        event_name="StopLogging",
        event_source="cloudtrail.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/omar-ops",
        actor_username="omar-ops",
        access_key_id="AKIAOMAROPS000000",
        read_only=False,
        error_code=None,
    )
    return score(enrich(e))


@pytest.fixture
def attack5a_benign():
    # Same StopLogging shape, EXCEPT: it was denied (failed call).
    e = _base_event(
        event_name="StopLogging",
        event_source="cloudtrail.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/carol-analyst",
        actor_username="carol-analyst",
        access_key_id="AKIACAROLANALYST0",
        read_only=False,
        error_code="AccessDenied",
    )
    return score(enrich(e))


# ---------- Attack 5b: S3 bucket made public ----------


@pytest.fixture
def attack5b_malicious():
    e = _base_event(
        event_name="PutPublicAccessBlock",
        event_source="s3.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/omar-ops",
        actor_username="omar-ops",
        access_key_id="AKIAOMAROPS000000",
        read_only=False,
        user_agent="aws-cli/2.17.0",
        error_code=None,
    )
    return score(enrich(e))


@pytest.fixture
def attack5b_benign():
    # Same event type, EXCEPT: it's Terraform managing the setting (legitimate).
    e = _base_event(
        event_name="PutPublicAccessBlock",
        event_source="s3.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/lab-admin",
        actor_username="lab-admin",
        access_key_id="AKIALABADMIN00000",
        read_only=False,
        user_agent="aws-sdk-go/1.44.0 (go1.21; terraform-provider-aws/5.0.0)",
        error_code=None,
    )
    return score(enrich(e))


# ---------- A completely unrelated, ordinary event ----------


@pytest.fixture
def ordinary_event():
    e = _base_event(
        event_name="ListUsers",
        event_source="iam.amazonaws.com",
        actor_arn="arn:aws:iam::123456789012:user/lab-admin",
        actor_username="lab-admin",
        access_key_id="AKIALABADMIN00000",
        read_only=True,
    )
    return score(enrich(e))


@pytest.fixture
def all_rules():
    from pathlib import Path

    from sigma_matcher import load_rules

    return load_rules(Path(__file__).parent.parent / "sigma_rules")
