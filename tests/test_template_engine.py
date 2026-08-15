"""Tests for the Step 4 template extraction engine."""

import pytest

from log_noise_reduction.models import NormalizedEvent
from log_noise_reduction.template_engine import (
    TemplateEngine,
    extract_template_and_signature,
    make_signature,
    should_merge_templates,
)
from log_noise_reduction.templates import TEMPLATE_DEFINITIONS

LOGIN_SUCCESS_TEMPLATE = "auth.login success user={email} ip={ip} method={method} request_id={uuid}"
LOGIN_FAILURE_TEMPLATE = "auth.login failure user={email} ip={ip} reason={reason} request_id={uuid}"
TOKEN_REFRESH_TEMPLATE = "auth.token refresh service_account={email} request_id={uuid}"
HEALTH_TEMPLATE = "system.health check status={status}"


def _event(message, category="unknown", severity="info", service="api", **kwargs):
    return NormalizedEvent(
        message=message, category=category, severity=severity, service=service, **kwargs
    )


def test_strict_mode_matches_auth_login_success():
    event = _event("user=alice login success", category="auth.success")
    template, _ = TemplateEngine(mode="strict").extract(event)
    assert template == LOGIN_SUCCESS_TEMPLATE


def test_strict_mode_matches_auth_login_failure():
    event = _event("login failed for bob reason=invalid_password", category="auth.failure")
    template, _ = TemplateEngine(mode="strict").extract(event)
    assert template == LOGIN_FAILURE_TEMPLATE


def test_strict_mode_matches_auth_token_refresh():
    event = _event("token refresh completed for service account", category="auth.token")
    template, _ = TemplateEngine(mode="strict").extract(event)
    assert template == TOKEN_REFRESH_TEMPLATE


def test_strict_mode_matches_system_health_check():
    event = _event("health check passed", category="system.health")
    template, _ = TemplateEngine(mode="strict").extract(event)
    assert template == HEALTH_TEMPLATE


def test_strict_mode_returns_stable_unknown_template():
    event = _event("completely unrelated message here")
    engine = TemplateEngine(mode="strict")
    template_a, _ = engine.extract(event)
    template_b, _ = engine.extract(event)
    assert template_a == "unknown"
    assert template_a == template_b


def test_adaptive_mode_masks_high_cardinality_values():
    message = (
        "user alice@example.com from 203.0.113.5 request_id=abc123xyz "
        "token abc_XYZ_789_def_456 id 123e4567-e89b-12d3-a456-426614174000 "
        "at 2026-01-15T09:00:00Z count 3"
    )
    template, _ = TemplateEngine(mode="adaptive").extract(_event(message))

    assert "{email}" in template
    assert "{ip}" in template
    assert "{request_id}" in template
    assert "{token}" in template
    assert "{uuid}" in template
    assert "{timestamp}" in template
    assert "{number}" in template
    assert "alice@example.com" not in template
    assert "203.0.113.5" not in template
    assert "123e4567-e89b-12d3-a456-426614174000" not in template
    assert "2026-01-15T09:00:00Z" not in template


def test_hybrid_mode_prefers_explicit_templates():
    event = _event("user=alice login success", category="auth.success")
    template, _ = TemplateEngine(mode="hybrid").extract(event)
    assert template == LOGIN_SUCCESS_TEMPLATE

    # Non-matching messages fall back to adaptive masking.
    fallback = _event("something odd happened 123e4567-e89b-12d3-a456-426614174000")
    template_fallback, _ = TemplateEngine(mode="hybrid").extract(fallback)
    assert "{uuid}" in template_fallback


def test_signature_stable_across_high_cardinality_values():
    engine = TemplateEngine(mode="hybrid")
    a = _event("user=alice@example.com login success", category="auth.success")
    b = _event("user=bob@example.com login success", category="auth.success")
    template_a, sig_a = engine.extract(a)
    template_b, sig_b = engine.extract(b)
    assert template_a == template_b
    assert sig_a == sig_b


def test_signature_changes_when_category_changes():
    assert make_signature("tpl", "auth.success", "info", "api") != make_signature(
        "tpl", "auth.failure", "info", "api"
    )


def test_signature_changes_when_severity_changes():
    assert make_signature("tpl", "auth.success", "info", "api") != make_signature(
        "tpl", "auth.success", "error", "api"
    )


def test_signature_changes_when_service_changes():
    assert make_signature("tpl", "auth.success", "info", "api") != make_signature(
        "tpl", "auth.success", "info", "web"
    )


def test_adaptive_mode_avoids_template_explosion():
    engine = TemplateEngine(mode="adaptive")
    a = _event("request 123e4567-e89b-12d3-a456-426614174000 from 203.0.113.5 by alice@example.com")
    b = _event("request 98765432-1111-2222-3333-444455556666 from 198.51.100.7 by bob@example.com")
    template_a, _ = engine.extract(a)
    template_b, _ = engine.extract(b)
    assert template_a == template_b
    assert "{uuid}" in template_a


def test_should_not_merge_when_category_differs():
    assert not should_merge_templates(
        "a b c", "a b c", "auth.success", "auth.failure", "info", "info"
    )


def test_should_not_merge_when_severity_differs():
    assert not should_merge_templates(
        "a b c", "a b c", "auth.success", "auth.success", "info", "error"
    )


def test_should_not_merge_when_outcome_differs():
    assert not should_merge_templates(
        "a b",
        "a b",
        "auth.success",
        "auth.success",
        "info",
        "info",
        outcome_a="success",
        outcome_b="failure",
    )


def test_should_not_merge_on_meaningful_action_words():
    assert not should_merge_templates(
        "login success", "login failure", "auth.success", "auth.success", "info", "info"
    )


def test_identical_templates_merge():
    assert should_merge_templates(
        "auth.login success user={email}",
        "auth.login success user={email}",
        "auth.success",
        "auth.success",
        "info",
        "info",
    )


def test_stable_reason_strings_are_preserved():
    message = "reason=invalid_password expired_token mfa_required account_locked"
    template, _ = TemplateEngine(mode="adaptive").extract(_event(message))
    assert "invalid_password" in template
    assert "expired_token" in template
    assert "mfa_required" in template
    assert "account_locked" in template


def test_unknown_template_is_deterministic():
    engine = TemplateEngine(mode="strict")
    t1, s1 = engine.extract(_event("nothing matches this at all"))
    t2, s2 = engine.extract(_event("nothing matches this at all"))
    assert t1 == t2 == "unknown"
    assert s1 == s2


def test_root_templates_reexports_definitions():
    import templates as root_templates
    from log_noise_reduction import templates as package_templates

    assert root_templates.TEMPLATE_DEFINITIONS is package_templates.TEMPLATE_DEFINITIONS
    assert len(TEMPLATE_DEFINITIONS) == 7


def test_extract_template_and_signature_uses_config_mode():
    event = _event("user=alice login success", category="auth.success")
    config = {"templates": {"mode": "strict"}}
    template, signature = extract_template_and_signature(event, config)
    assert template == LOGIN_SUCCESS_TEMPLATE
    assert signature == make_signature(template, event.category, event.severity, event.service)

    unknown_template, _ = extract_template_and_signature(_event("nothing matches"), config)
    assert unknown_template == "unknown"

    # Default (no config) is hybrid: the same event still matches explicitly.
    hybrid_template, _ = extract_template_and_signature(event)
    assert hybrid_template == LOGIN_SUCCESS_TEMPLATE


def test_invalid_mode_raises():
    with pytest.raises(ValueError):
        TemplateEngine(mode="bogus")
    with pytest.raises(ValueError):
        extract_template_and_signature(_event("x"), {"templates": {"mode": "bogus"}})
    with pytest.raises(ValueError):
        TemplateEngine(config={"templates": {"mode": "bogus"}})


def test_template_engine_accepts_config_provided_mode():
    strict_engine = TemplateEngine(config={"templates": {"mode": "strict"}})
    template, _ = strict_engine.extract(_event("user=alice login success", category="auth.success"))
    assert template == LOGIN_SUCCESS_TEMPLATE

    adaptive_engine = TemplateEngine(config={"templates": {"mode": "adaptive"}})
    adaptive_template, _ = adaptive_engine.extract(_event("odd thing 203.0.113.5"))
    assert "{ip}" in adaptive_template

    # Explicit mode still wins over config.
    explicit = TemplateEngine(mode="adaptive", config={"templates": {"mode": "strict"}})
    explicit_template, _ = explicit.extract(_event("odd thing 203.0.113.5"))
    assert "{ip}" in explicit_template


def test_masking_helpers_still_reexported_by_normalizer():
    # Regression: masking was moved to a shared module; the public names stay.
    from log_noise_reduction.normalizer import (
        mask_variables,
        redact_email,
        redact_ip,
        redact_token,
    )

    assert mask_variables("hello 203.0.113.5") == "hello {ip}"
    assert redact_ip("203.0.113.5") == "203.0.113.0"
    assert "***" in redact_email("alice@example.com")
    assert redact_token("abc") == "***"
