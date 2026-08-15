"""Integration tests: reader -> normalizer -> template_engine -> grouper.

Exercises the full grouping path over synthetic GCP-style JSONL: repeated
successful logins, password-spray failures, token refreshes, health checks,
and one malformed line.
"""

import json
from pathlib import Path
from typing import Any

from log_noise_reduction.config import (
    load_config,
    merge_with_defaults,
    validate_config,
)
from log_noise_reduction.grouper import group_events
from log_noise_reduction.normalizer import normalize_event
from log_noise_reduction.reader import read_events
from log_noise_reduction.template_engine import extract_template_and_signature

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "default.json"


def _config() -> dict[str, Any]:
    return validate_config(merge_with_defaults(load_config(CONFIG_PATH)))


def _write_fixture(tmp_path: Path) -> Path:
    successes = [
        {
            "timestamp": f"2026-01-15T09:00:0{i}Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.auth.login",
            "outcome": "success",
            "protoPayload": {
                "authenticationInfo": {"principalEmail": f"user{i}@example.com"},
                "requestMetadata": {"callerIp": f"203.0.113.{10 + i}"},
                "requestId": f"3b2f7f06-000{i}-4000-8000-00000000000{i}",
            },
        }
        for i in (1, 2, 3)
    ]
    failures = [
        {
            "timestamp": f"2026-01-15T09:10:0{i}Z",
            "severity": "ERROR",
            "service": "google.cloud.audit",
            "methodName": "google.auth.login",
            "outcome": "failure",
            "status": {"message": "invalid_password"},
            "protoPayload": {
                "authenticationInfo": {"principalEmail": f"spray{i}@example.com"},
                "requestMetadata": {"callerIp": "203.0.113.99"},
                "requestId": f"3b2f7f06-001{i}-4000-8000-00000000001{i}",
            },
        }
        for i in (1, 2)
    ]
    refreshes = [
        {
            "timestamp": f"2026-01-15T09:20:0{i}Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.iam.serviceaccounts.signJwt",
            "message": "service account token refresh completed",
            "protoPayload": {
                "authenticationInfo": {
                    "principalEmail": "svc-pipeline@proj.iam.gserviceaccount.com"
                },
                "requestId": f"3b2f7f06-002{i}-4000-8000-00000000002{i}",
            },
        }
        for i in (1, 2)
    ]
    health = [
        {
            "timestamp": f"2026-01-15T09:30:0{i}Z",
            "severity": "INFO",
            "service": "gke-container",
            "message": "health check passed",
        }
        for i in (1, 2)
    ]
    lines = successes + failures + refreshes + health + ["{invalid json"]
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(json.dumps(line) for line in lines) + "\n", encoding="utf-8")
    return path


def _run_pipeline(tmp_path: Path, config: dict[str, Any]) -> Any:
    events = read_events([str(_write_fixture(tmp_path))], format_hint="auto")
    normalized = []
    for raw in events:
        event = normalize_event(raw, config)
        template, signature = extract_template_and_signature(event, config)
        event.template = template
        event.signature = signature
        normalized.append(event)
    return group_events(normalized, config)


def test_successful_logins_form_one_cluster(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    successes = [c for c in clusters if c.category == "auth.success"]
    assert len(successes) == 1
    assert successes[0].count == 3


def test_failures_form_a_separate_cluster(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    failures = [c for c in clusters if c.category == "auth.failure"]
    assert len(failures) == 1
    assert failures[0].count == 2
    successes = [c for c in clusters if c.category == "auth.success"][0]
    assert failures[0].signature != successes.signature


def test_token_refreshes_form_a_separate_cluster(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    tokens = [c for c in clusters if c.category == "auth.token"]
    assert len(tokens) == 1
    assert tokens[0].count == 2


def test_health_checks_form_a_separate_cluster(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    health = [c for c in clusters if c.category == "system.health"]
    assert len(health) == 1
    assert health[0].count == 2


def test_malformed_lines_do_not_crash_grouping(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    # Malformed events still normalize safely and group into an unknown cluster;
    # valid clusters must remain intact.
    total = sum(c.count for c in clusters)
    assert total == 10
    assert any(c.category == "auth.success" for c in clusters)


def test_distinct_principals_and_ips_counted(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    successes = [c for c in clusters if c.category == "auth.success"][0]
    failures = [c for c in clusters if c.category == "auth.failure"][0]
    assert successes.distinct_principals == 3
    assert successes.distinct_ips == 3
    assert successes.distinct_request_ids == 3
    # Password-spray: 2 distinct users, 1 shared IP.
    assert failures.distinct_principals == 2
    assert failures.distinct_ips == 1


def test_first_and_last_seen_correct(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    successes = [c for c in clusters if c.category == "auth.success"][0]
    assert successes.first_seen == "2026-01-15T09:00:01.000Z"
    assert successes.last_seen == "2026-01-15T09:00:03.000Z"


def test_clusters_sorted_by_count_descending(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path, _config())
    counts = [c.count for c in clusters]
    assert counts == sorted(counts, reverse=True)
    assert counts[0] == 3  # successful logins are the largest cluster
