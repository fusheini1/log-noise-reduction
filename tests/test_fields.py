"""Tests for Step 3 field extraction."""

import json

from log_noise_reduction.fields import (
    extract_common_fields,
    extract_fields,
    flatten_json,
    normalize_field_name,
    parse_key_value,
    parse_leading_tokens,
)


def test_extracts_key_value_pairs():
    fields = parse_key_value("user=alice status=200 msg=\"hello world\" reason='denied'")
    assert fields["user"] == "alice"
    assert fields["status"] == "200"
    assert fields["msg"] == "hello world"
    assert fields["reason"] == "denied"


def test_extracts_key_value_pairs_with_dotted_keys():
    fields = parse_key_value("request.id=abc service.name=api")
    assert fields == {"request.id": "abc", "service.name": "api"}


def test_flattens_json_fields():
    flat = flatten_json({"a": {"b": {"c": 1}}, "d": [1, 2], "e": "x"})
    assert flat == {"a.b.c": 1, "d": [1, 2], "e": "x"}


def test_extracts_gcp_style_nested_fields():
    payload = {
        "protoPayload": {
            "authenticationInfo": {"principalEmail": "alice@example.com"},
            "requestMetadata": {"callerIp": "203.0.113.5"},
            "methodName": "google.storage.objects.create",
        },
        "severity": "INFO",
        "message": "created object",
    }
    fields = extract_fields(json.dumps(payload), payload)
    common = extract_common_fields(fields)

    assert common["principal"] == "alice@example.com"
    assert common["ip"] == "203.0.113.5"
    assert common["action"] == "google.storage.objects.create"
    assert common["severity"] == "INFO"
    assert common["message"] == "created object"


def test_normalizes_field_names():
    assert normalize_field_name("user") == "principal"
    assert normalize_field_name("callerIp") == "ip"
    assert normalize_field_name("requestId") == "request_id"
    assert normalize_field_name("eventType") == "event_type"
    assert normalize_field_name("someCamelCase") == "some_camel_case"


def test_parses_leading_iso_timestamp():
    ts, sev, svc = parse_leading_tokens(
        "2026-01-15T08:01:01Z WARNING auth.login failure user=carol@example.com "
        "ip=198.51.100.23 reason=invalid_password request_id=abc"
    )
    assert ts == "2026-01-15T08:01:01Z"
    assert sev == "WARNING"
    assert svc is None


def test_parses_leading_severity_token():
    ts, sev, svc = parse_leading_tokens(
        "2026-01-15T08:03:00Z CRITICAL auth.admin.login user=admin@example.com"
    )
    assert ts == "2026-01-15T08:03:00Z"
    assert sev == "CRITICAL"
    assert svc is None


def test_extract_fields_strips_leading_tokens_and_keeps_key_values():
    fields = extract_fields(
        "2026-01-15T08:01:01Z WARNING auth.login failure user=carol@example.com "
        "ip=198.51.100.23 reason=invalid_password request_id=abc"
    )
    assert fields["timestamp"] == "2026-01-15T08:01:01Z"
    assert fields["severity"] == "WARNING"
    assert fields["principal"] == "carol@example.com"
    assert fields["ip"] == "198.51.100.23"
    assert fields["reason"] == "invalid_password"
    assert fields["request_id"] == "abc"


def test_extracts_epoch_timestamp():
    ts, sev, svc = parse_leading_tokens("1768464060 INFO auth.login success user=frank@example.com")
    assert ts == "1768464060"
    assert sev == "INFO"
    assert svc is None


def test_timestamp_without_severity():
    ts, sev, svc = parse_leading_tokens("2026-01-15T08:01:01Z only a timestamp no severity")
    assert ts == "2026-01-15T08:01:01Z"
    assert sev is None
    assert svc is None


def test_severity_without_timestamp():
    ts, sev, svc = parse_leading_tokens("WARNING severity only no timestamp")
    assert ts is None
    assert sev == "WARNING"
    assert svc is None


def test_no_leading_tokens_falls_back_safely():
    assert parse_leading_tokens("user=alice status=200 login success") == (None, None, None)
    assert parse_leading_tokens('{"severity": "INFO", "message": "created"}') == (None, None, None)
    assert parse_leading_tokens("BAD LINE missing timestamp and structure") == (None, None, None)


def test_extracts_bracketed_service_tag():
    ts, sev, svc = parse_leading_tokens("[auth] user logged in")
    assert svc == "auth"
    assert ts is None
    assert sev is None


def test_extracts_colon_service_tag():
    ts, sev, svc = parse_leading_tokens("nginx: 1.2.3.4 connected")
    assert svc == "nginx"
    assert ts is None
    assert sev is None


def test_extracts_service_tag_with_timestamp_and_severity():
    ts, sev, svc = parse_leading_tokens(
        "2026-01-15T00:00:00Z INFO [sshd] Accepted publickey for alice"
    )
    assert ts == "2026-01-15T00:00:00Z"
    assert sev == "INFO"
    assert svc == "sshd"


def test_does_not_consume_plain_message_words():
    ts, sev, svc = parse_leading_tokens(
        "2026-01-15T00:00:00Z WARNING auth.login failure user=carol@example.com"
    )
    assert ts == "2026-01-15T00:00:00Z"
    assert sev == "WARNING"
    assert svc is None  # 'auth.login' has no brackets or trailing colon


def test_missing_service_tag_is_graceful():
    assert parse_leading_tokens("2026-01-15T00:00:00Z INFO login success")[2] is None
    assert parse_leading_tokens("[auth]")[2] == "auth"  # service-only line


def test_service_tag_alongside_key_value_pairs():
    fields = extract_fields("[auth] login success user=alice@example.com ip=203.0.113.10")
    assert fields["service"] == "auth"
    assert fields["principal"] == "alice@example.com"
    assert fields["ip"] == "203.0.113.10"
