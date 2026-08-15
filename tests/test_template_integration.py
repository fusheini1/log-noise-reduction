"""Round-trip integration: ``reader.read_events`` -> ``normalizer.normalize_event``
-> ``template_engine.extract_template_and_signature``.

Uses synthetic GCP-style JSONL audit logs written to a temp file and the
shipped config. This is NOT grouping: it asserts stable templates and
signatures, semantic separation, and signature counts at the template-engine
level only.
"""

import json
from pathlib import Path

import pytest

from log_noise_reduction.config import load_config, merge_with_defaults, validate_config
from log_noise_reduction.models import NormalizedEvent
from log_noise_reduction.normalizer import normalize_event
from log_noise_reduction.reader import read_events
from log_noise_reduction.template_engine import extract_template_and_signature

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "default.json"

LOGIN_SUCCESS_TEMPLATE = "auth.login success user={email} ip={ip} method={method} request_id={uuid}"
TOKEN_REFRESH_TEMPLATE = "auth.token refresh service_account={email} request_id={uuid}"
HEALTH_TEMPLATE = "system.health check status={status}"
ADMIN_TEMPLATE = "auth.admin.login user={email} ip={ip} request_id={uuid}"


def _success_event(timestamp, request_id, user, ip):
    return {
        "timestamp": timestamp,
        "severity": "INFO",
        "service": "google.cloud.audit",
        "methodName": "google.auth.login",
        "outcome": "success",
        "protoPayload": {
            "authenticationInfo": {"principalEmail": user},
            "requestMetadata": {"callerIp": ip},
            "requestId": request_id,
        },
    }


def _failure_event(timestamp, request_id, user, ip):
    return {
        "timestamp": timestamp,
        "severity": "ERROR",
        "service": "google.cloud.audit",
        "methodName": "google.auth.login",
        "outcome": "failure",
        "status": {"message": "invalid_password"},
        "protoPayload": {
            "authenticationInfo": {"principalEmail": user},
            "requestMetadata": {"callerIp": ip},
            "requestId": request_id,
        },
    }


def _token_refresh_event(timestamp, request_id):
    return {
        "timestamp": timestamp,
        "severity": "INFO",
        "service": "google.cloud.audit",
        "methodName": "google.iam.serviceaccounts.signJwt",
        "message": "service account token refresh completed",
        "protoPayload": {
            "authenticationInfo": {"principalEmail": "svc-pipeline@proj.iam.gserviceaccount.com"},
            "requestId": request_id,
        },
    }


def _health_event(timestamp, severity="INFO"):
    return {
        "timestamp": timestamp,
        "severity": severity,
        "service": "gke-container",
        "message": "health check passed",
    }


def _audit_lines():
    lines = [
        _success_event(
            "2026-01-15T09:00:00Z",
            "3b2f7f06-0001-4000-8000-000000000001",
            "alice@example.com",
            "203.0.113.10",
        ),
        _success_event(
            "2026-01-15T09:01:00Z",
            "3b2f7f06-0002-4000-8000-000000000002",
            "bob@example.com",
            "198.51.100.20",
        ),
        _success_event(
            "2026-01-15T09:02:00Z",
            "3b2f7f06-0003-4000-8000-000000000003",
            "carol@example.com",
            "192.0.2.30",
        ),
        _failure_event(
            "2026-01-15T09:10:00Z",
            "3b2f7f06-0004-4000-8000-000000000004",
            "mallory@example.com",
            "203.0.113.99",
        ),
        _failure_event(
            "2026-01-15T09:11:00Z",
            "3b2f7f06-0005-4000-8000-000000000005",
            "trudy@example.com",
            "203.0.113.99",
        ),
        _failure_event(
            "2026-01-15T09:12:00Z",
            "3b2f7f06-0006-4000-8000-000000000006",
            "eve@example.com",
            "203.0.113.99",
        ),
        _token_refresh_event("2026-01-15T09:20:00Z", "3b2f7f06-0007-4000-8000-000000000007"),
        _token_refresh_event("2026-01-15T09:21:00Z", "3b2f7f06-0008-4000-8000-000000000008"),
        _health_event("2026-01-15T09:30:00Z"),
        _health_event("2026-01-15T09:31:00Z"),
        {
            "timestamp": "2026-01-15T09:40:00Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.admin.login",
            "message": "admin login by administrator",
            "protoPayload": {"authenticationInfo": {"principalEmail": "root@example.com"}},
        },
        "{invalid json",
        {
            "severity": "WARNING",
            "service": "worker",
            "message": "queue backlog exceeded threshold",
        },
    ]
    return [json.dumps(line) if isinstance(line, dict) else line for line in lines]


def _config():
    return validate_config(merge_with_defaults(load_config(CONFIG_PATH)))


def _run_pipeline(path: Path) -> list[tuple[str, str, NormalizedEvent]]:
    config = _config()
    results: list[tuple[str, str, NormalizedEvent]] = []
    for raw in read_events([str(path)]):
        normalized = normalize_event(raw, config)
        template, signature = extract_template_and_signature(normalized, config)
        results.append((template, signature, normalized))
    return results


def _write_lines(lines, tmp_path) -> Path:
    path: Path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


@pytest.fixture
def audit_file(tmp_path):
    return _write_lines(_audit_lines(), tmp_path)


def test_round_trip_pipeline_works(audit_file):
    results = _run_pipeline(audit_file)
    assert len(results) == 13
    assert sum(1 for _, _, event in results if event.raw_event.parsed) == 12

    malformed = [event for _, _, event in results if not event.raw_event.parsed]
    assert len(malformed) == 1
    assert malformed[0].category == "unknown"


def test_deterministic_across_two_runs(audit_file):
    first = [(template, signature) for template, signature, _ in _run_pipeline(audit_file)]
    second = [(template, signature) for template, signature, _ in _run_pipeline(audit_file)]
    assert first == second


def test_high_cardinality_events_collapse_to_same_signature(audit_file):
    results = _run_pipeline(audit_file)
    successes = [r for r in results if r[2].category == "auth.success"]
    failures = [r for r in results if r[2].category == "auth.failure"]

    assert len(successes) == 3
    assert len(failures) == 3
    assert {template for template, _, _ in successes} == {LOGIN_SUCCESS_TEMPLATE}
    assert {signature for _, signature, _ in successes} == {successes[0][1]}
    # GCP failures carry their reason in ``status.message``, which is extracted
    # as the message; the stable reason string is preserved as the template.
    failure_templates = {template for template, _, _ in failures}
    assert len(failure_templates) == 1
    assert "invalid_password" in next(iter(failure_templates))
    assert {signature for _, signature, _ in failures} == {failures[0][1]}


def test_signature_counts_are_stable(audit_file):
    results = _run_pipeline(audit_file)
    counts: dict[str, int] = {}
    for _, signature, _ in results:
        counts[signature] = counts.get(signature, 0) + 1

    success_sig = next(s for t, s, e in results if e.category == "auth.success")
    failure_sig = next(s for t, s, e in results if e.category == "auth.failure")
    token_sig = next(s for t, s, e in results if e.category == "auth.token")
    health_sig = next(s for t, s, e in results if e.category == "system.health")

    assert counts[success_sig] >= 2
    assert counts[failure_sig] >= 2
    assert counts[token_sig] >= 2
    assert counts[health_sig] >= 2
    # No template explosion: a handful of distinct signatures for 13 events.
    assert len(counts) <= 9


def test_success_and_failure_signatures_differ(audit_file):
    results = _run_pipeline(audit_file)
    success = next(r for r in results if r[2].category == "auth.success")
    failure = next(r for r in results if r[2].category == "auth.failure")
    assert success[0] != failure[0]
    assert success[1] != failure[1]


def test_admin_login_does_not_merge_with_normal_login(audit_file):
    results = _run_pipeline(audit_file)
    admin = next(r for r in results if r[2].category == "auth.admin")
    success = next(r for r in results if r[2].category == "auth.success")
    assert admin[0] == ADMIN_TEMPLATE
    assert admin[0] != success[0]
    assert admin[1] != success[1]


def test_token_refresh_and_health_signatures_stable(audit_file):
    results = _run_pipeline(audit_file)
    assert {t for t, _, e in results if e.category == "auth.token"} == {TOKEN_REFRESH_TEMPLATE}
    assert {t for t, _, e in results if e.category == "system.health"} == {HEALTH_TEMPLATE}


def test_malformed_and_missing_timestamp_do_not_crash(audit_file):
    results = _run_pipeline(audit_file)

    malformed = next(e for _, _, e in results if not e.raw_event.parsed)
    assert malformed.category == "unknown"

    missing_ts = next(e for _, _, e in results if e.timestamp is None and e.raw_event.parsed)
    assert missing_ts.message == "queue backlog exceeded threshold"

    # Every event still got a template, so extraction never stalled.
    assert len({t for t, _, _ in results}) >= 5


def test_category_separation(tmp_path):
    lines = [
        json.dumps(
            _success_event("2026-01-15T10:00:00Z", "rid-a-0001", "a@example.com", "203.0.113.10")
        ),
        json.dumps(_token_refresh_event("2026-01-15T10:01:00Z", "rid-a-0002")),
    ]
    results = _run_pipeline(_write_lines(lines, tmp_path))
    templates = {t for t, _, _ in results}
    signatures = {s for _, s, _ in results}
    assert len(templates) == 2
    assert len(signatures) == 2


def test_severity_separation(tmp_path):
    lines = [
        json.dumps(_health_event("2026-01-15T11:00:00Z", "INFO")),
        json.dumps(_health_event("2026-01-15T11:01:00Z", "WARNING")),
    ]
    results = _run_pipeline(_write_lines(lines, tmp_path))
    assert len({t for t, _, _ in results}) == 1
    assert len({s for _, s, _ in results}) == 2


def test_service_separation(tmp_path):
    base = _success_event("2026-01-15T12:00:00Z", "rid-b-0001", "a@example.com", "203.0.113.10")
    alt = dict(base, service="other.service")
    lines = [json.dumps(base), json.dumps(alt)]
    results = _run_pipeline(_write_lines(lines, tmp_path))
    assert len({t for t, _, _ in results}) == 1
    assert len({s for _, s, _ in results}) == 2
