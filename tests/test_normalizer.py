"""Tests for Step 3 event normalization."""

from pathlib import Path

import pytest

from log_noise_reduction.config import ConfigError
from log_noise_reduction.models import NormalizedEvent, RawEvent
from log_noise_reduction.normalizer import (
    classify_category,
    mask_variables,
    normalize_event,
    normalize_outcome,
    normalize_severity,
    redact_email,
    redact_ip,
    redact_token,
)
from log_noise_reduction.utils import sha256_text


def test_normalizes_timestamp_to_utc():
    raw = RawEvent(
        line_number=1,
        source_file="t.log",
        raw='{"timestamp": "2024-01-15T10:30:00+02:00"}',
        parsed=True,
        fields={"timestamp": "2024-01-15T10:30:00+02:00"},
    )
    normalized = normalize_event(raw)
    assert normalized.timestamp == "2024-01-15T08:30:00.000Z"


def test_missing_timestamp_is_none():
    raw = RawEvent(
        line_number=1, source_file="t.log", raw="no timestamp here", parsed=True, fields={}
    )
    assert normalize_event(raw).timestamp is None


def test_normalizes_severity():
    assert normalize_severity("ERROR") == "error"
    assert normalize_severity("WARN") == "warning"
    assert normalize_severity("critical") == "critical"
    assert normalize_severity("DEBUG") == "debug"
    assert normalize_severity("INFO") == "info"
    assert normalize_severity("something-else") == "info"
    assert normalize_severity(None) == "info"


def test_classifies_auth_success():
    assert classify_category("login success for alice") == "auth.success"


def test_classifies_auth_failure():
    assert classify_category("authentication failed for bob") == "auth.failure"


def test_classifies_auth_token():
    assert classify_category("token refresh completed") == "auth.token"


def test_classifies_system_health():
    assert classify_category("health check passed") == "system.health"


def test_normalizes_outcome():
    assert normalize_outcome("success") == "success"
    assert normalize_outcome("failed") == "failure"
    assert normalize_outcome("denied") == "failure"
    assert normalize_outcome(None) == "unknown"


def test_masks_ip_email_uuid_number_request_id():
    text = (
        "request from 203.0.113.5 by alice@example.com "
        "id 123e4567-e89b-12d3-a456-426614174000 request_id=abc123xyz retry 3"
    )
    masked = mask_variables(text)

    assert "{ip}" in masked
    assert "{email}" in masked
    assert "{uuid}" in masked
    assert "{request_id}" in masked
    assert "{number}" in masked
    assert "203.0.113.5" not in masked
    assert "alice@example.com" not in masked
    assert "123e4567-e89b-12d3-a456-426614174000" not in masked


def test_preserves_stable_reason_strings():
    text = 'reason="invalid_password" login failed for user'
    masked = mask_variables(text)

    assert "invalid_password" in masked
    assert "login failed" in masked


def test_handles_malformed_raw_event_safely():
    raw = RawEvent(
        line_number=1,
        source_file="t.log",
        raw="this line is not parseable at all {",
        parsed=False,
        errors=["invalid JSON: ..."],
    )
    normalized = normalize_event(raw)

    assert isinstance(normalized, NormalizedEvent)
    assert normalized.category == "unknown"
    assert normalized.severity == "info"
    assert normalized.outcome == "unknown"
    assert normalized.timestamp is None
    assert normalized.message == raw.raw


def test_returns_template_and_signature():
    raw = RawEvent(
        line_number=1,
        source_file="t.log",
        raw="user alice login success",
        parsed=True,
        fields={},
    )
    normalized = normalize_event(raw)

    assert isinstance(normalized, NormalizedEvent)
    assert normalized.template
    assert normalized.signature
    assert normalized.signature == sha256_text(normalized.template)


def test_infers_fields_from_text():
    raw = RawEvent(
        line_number=1,
        source_file="t.log",
        raw="user=alice status=200 login success",
        parsed=True,
        fields={},
    )
    normalized = normalize_event(raw)

    assert normalized.principal == "alice"
    assert normalized.outcome == "success"
    assert normalized.category == "auth.success"


def test_redaction_helpers():
    assert "***" in redact_email("alice@example.com")
    assert redact_ip("203.0.113.5") == "203.0.113.0"
    assert redact_token("super-secret-token") == "supe***"


def test_default_classification_still_works_without_config():
    assert classify_category("login failed", {}) == "auth.failure"
    assert classify_category("health check ok", {}) == "system.health"


def test_custom_keyword_extends_existing_category():
    config = {
        "normalization": {"category_classification": {"keywords": {"auth.mfa": ["sms code"]}}}
    }
    assert classify_category("sms code entered by alice", {}, config) == "auth.mfa"


def test_custom_priority_changes_classification_deterministically():
    config = {
        "normalization": {"category_classification": {"priority": ["auth.admin", "auth.failure"]}}
    }
    # Default order checks auth.failure before auth.admin...
    assert classify_category("admin login failed", {}, None) == "auth.failure"
    # ...but an explicit priority flips the winner for the same input.
    assert classify_category("admin login failed", {}, config) == "auth.admin"


def test_custom_fallback_category_is_used_when_nothing_matches():
    config = {"normalization": {"category_classification": {"fallback_category": "review"}}}
    assert classify_category("nothing matches here", {}, config) == "review"
    assert classify_category("nothing matches here", {}, None) == "unknown"


def test_classification_is_case_insensitive():
    assert classify_category("AUTHENTICATION FAILED for bob", {}, None) == "auth.failure"
    config = {
        "normalization": {
            "category_classification": {"keywords": {"auth.failure": ["WRONG PASSWORD"]}}
        }
    }
    assert classify_category("wrong password entered", {}, config) == "auth.failure"


def test_high_cardinality_fields_are_not_searched():
    config = {"normalization": {"category_classification": {"enabled": True}}}
    fields = {
        "principal": "admin@example.com",
        "ip": "10.0.0.1",
        "request_id": "abc-123",
        "service": "billing",
    }
    assert classify_category("operation completed", fields, config) == "unknown"


def test_invalid_category_classification_raises_config_error():
    config = {"normalization": {"category_classification": {"priority": "not-a-list"}}}
    with pytest.raises(ConfigError):
        classify_category("login failed", {}, config)


def test_leading_severity_normalized_to_lowercase():
    warning = normalize_event(
        RawEvent(
            raw="2026-01-15T08:01:01Z WARNING auth.login failure user=carol@example.com",
            parsed=True,
        )
    )
    assert warning.severity == "warning"
    assert warning.timestamp == "2026-01-15T08:01:01.000Z"

    critical = normalize_event(
        RawEvent(
            raw="2026-01-15T08:03:00Z CRITICAL auth.admin.login user=admin@example.com",
            parsed=True,
        )
    )
    assert critical.severity == "critical"


def test_sample_auth_admin_line_normalizes_to_critical():
    project_root = Path(__file__).resolve().parents[1]
    lines = (project_root / "sample_auth.log").read_text(encoding="utf-8").splitlines()
    admin_line = next(line for line in lines if "auth.admin.login" in line)
    normalized = normalize_event(RawEvent(raw=admin_line, parsed=True))
    assert normalized.severity == "critical"


def test_sample_auth_spray_line_normalizes_to_warning():
    project_root = Path(__file__).resolve().parents[1]
    lines = (project_root / "sample_auth.log").read_text(encoding="utf-8").splitlines()
    spray_line = next(
        line for line in lines if "auth.login failure" in line and "carol@example.com" in line
    )
    normalized = normalize_event(RawEvent(raw=spray_line, parsed=True))
    assert normalized.severity == "warning"
