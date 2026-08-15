"""End-to-end integration: ``reader.read_events()`` -> ``normalizer.normalize_event()``.

Uses synthetic GCP-style JSONL data written to temp files (plain and gzip)
and the shipped ``config/default.json`` so classification runs config-driven.
"""

import gzip
import json
from pathlib import Path
from typing import Any

from log_noise_reduction.config import load_config, merge_with_defaults
from log_noise_reduction.models import NormalizedEvent
from log_noise_reduction.normalizer import normalize_event
from log_noise_reduction.reader import read_events

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "default.json"

SUCCESS_EVENT = {
    "timestamp": "2026-01-15T09:00:00Z",
    "severity": "INFO",
    "service": "google.cloud.audit",
    "methodName": "google.auth.login",
    "outcome": "success",
    "protoPayload": {
        "authenticationInfo": {"principalEmail": "alice@example.com"},
        "requestMetadata": {"callerIp": "203.0.113.10"},
        "requestId": "3b2f7f06-9b7a-4d5e-a67f-2f3e4f5b6e13",
    },
}

FAILURE_EVENT = {
    "timestamp": "2026-01-15T09:01:00Z",
    "severity": "ERROR",
    "service": "google.cloud.audit",
    "methodName": "google.auth.login",
    "outcome": "failure",
    "status": {"message": "invalid_password"},
    "protoPayload": {
        "authenticationInfo": {"principalEmail": "bob@example.com"},
        "requestMetadata": {"callerIp": "198.51.100.20"},
    },
}

TOKEN_REFRESH_EVENT = {
    "timestamp": "2026-01-15T09:02:00Z",
    "severity": "INFO",
    "service": "google.cloud.audit",
    "methodName": "google.iam.serviceaccounts.signJwt",
    "message": "service account token refresh completed",
    "protoPayload": {
        "authenticationInfo": {"principalEmail": "svc-pipeline@proj.iam.gserviceaccount.com"}
    },
}

HEALTH_EVENT = {
    "timestamp": "2026-01-15T09:03:00Z",
    "severity": "INFO",
    "service": "gke-container",
    "message": "health check passed for node-pool-a",
}

MISSING_TIMESTAMP_EVENT = {
    "severity": "WARNING",
    "service": "worker",
    "message": "queue backlog exceeded threshold",
}

OFFSET_TIMESTAMP_EVENT = {
    "timestamp": "2026-01-15T10:00:00+02:00",
    "severity": "INFO",
    "message": "scheduled job completed",
}


def _config() -> dict[str, Any]:
    return merge_with_defaults(load_config(CONFIG_PATH))


def _normalize(path: Path) -> list[NormalizedEvent]:
    return [normalize_event(event, _config()) for event in read_events([str(path)])]


def test_reader_normalizer_success_event(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(SUCCESS_EVENT) + "\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 1
    event = events[0]

    assert event.raw_event.parsed
    assert event.timestamp == "2026-01-15T09:00:00.000Z"
    assert event.severity == "info"
    assert event.principal == "alice@example.com"
    assert event.ip == "203.0.113.10"
    assert event.request_id == "3b2f7f06-9b7a-4d5e-a67f-2f3e4f5b6e13"
    assert event.category == "auth.success"


def test_reader_normalizer_failure_event(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(FAILURE_EVENT) + "\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 1
    event = events[0]

    assert event.category == "auth.failure"
    assert event.outcome == "failure"
    assert event.principal == "bob@example.com"
    assert event.ip == "198.51.100.20"
    # The failure reason is captured in the flattened fields and/or message.
    assert "invalid_password" in json.dumps(event.fields) or "invalid_password" in event.message


def test_reader_normalizer_token_refresh_event(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(TOKEN_REFRESH_EVENT) + "\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 1
    event = events[0]

    assert event.category == "auth.token"
    assert event.principal == "svc-pipeline@proj.iam.gserviceaccount.com"


def test_reader_normalizer_health_event(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(HEALTH_EVENT) + "\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 1
    assert events[0].category == "system.health"


def test_malformed_json_does_not_crash(tmp_path) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text("{invalid json\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 1
    event = events[0]

    assert not event.raw_event.parsed
    assert event.raw_event.errors
    assert event.category == "unknown"
    assert event.severity == "info"


def test_missing_timestamp_is_handled(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(MISSING_TIMESTAMP_EVENT) + "\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 1
    event = events[0]

    assert event.timestamp is None
    assert event.severity == "warning"
    assert event.category == "unknown"


def test_timezone_offset_is_converted_to_utc(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text(json.dumps(OFFSET_TIMESTAMP_EVENT) + "\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 1
    assert events[0].timestamp == "2026-01-15T08:00:00.000Z"


def test_gzip_jsonl_path(tmp_path) -> None:
    path = tmp_path / "audit.jsonl.gz"
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        fh.write(json.dumps(SUCCESS_EVENT) + "\n")

    events = _normalize(path)
    assert len(events) == 1
    assert events[0].category == "auth.success"
    assert events[0].principal == "alice@example.com"


def test_full_path_multiple_events(tmp_path) -> None:
    path = tmp_path / "combined.jsonl"
    lines = [
        json.dumps(SUCCESS_EVENT),
        json.dumps(FAILURE_EVENT),
        json.dumps(TOKEN_REFRESH_EVENT),
        json.dumps(HEALTH_EVENT),
        json.dumps(MISSING_TIMESTAMP_EVENT),
        json.dumps(OFFSET_TIMESTAMP_EVENT),
        "{invalid json",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    events = _normalize(path)
    assert len(events) == 7
    assert [event.category for event in events] == [
        "auth.success",
        "auth.failure",
        "auth.token",
        "system.health",
        "unknown",
        "unknown",
        "unknown",
    ]
    assert sum(1 for event in events if not event.raw_event.parsed) == 1
