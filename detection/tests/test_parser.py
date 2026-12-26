from parser import normalize_event


def test_normalize_event_basic_fields():
    raw = {
        "eventTime": "2026-12-23T10:00:00Z",
        "eventName": "CreateUser",
        "eventSource": "iam.amazonaws.com",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113.5",
        "userAgent": "aws-cli/2.17.0",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::123456789012:user/lab-admin",
            "userName": "lab-admin",
            "accessKeyId": "AKIAEXAMPLE000000",
        },
        "requestParameters": {"userName": "new-user"},
    }
    event = normalize_event(raw)

    assert event["event_name"] == "CreateUser"
    assert event["actor_arn"] == "arn:aws:iam::123456789012:user/lab-admin"
    assert event["actor_username"] == "lab-admin"
    assert event["access_key_id"] == "AKIAEXAMPLE000000"
    assert event["request_parameters"] == {"userName": "new-user"}


def test_normalize_event_missing_nested_fields_does_not_crash():
    # A minimal, sparse event should not raise, and missing fields
    # should come back as None/empty rather than crashing the parser.
    raw = {"eventName": "SomeEvent"}
    event = normalize_event(raw)

    assert event["event_name"] == "SomeEvent"
    assert event["actor_arn"] is None
    assert event["request_parameters"] == {}
