"""Integration tests: reader -> normalizer -> template_engine -> grouper -> scorer.

Runs the full pipeline (minus reporting/CLI) over synthetic GCP-style JSONL
and asserts the scoring decisions: health checks suppressed, password spray
alerted, routine logins suppressed.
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
from log_noise_reduction.models import EventCluster, NormalizedEvent
from log_noise_reduction.normalizer import normalize_event
from log_noise_reduction.reader import read_events
from log_noise_reduction.scorer import score_clusters
from log_noise_reduction.template_engine import extract_template_and_signature

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "default.json"


def _config() -> dict[str, Any]:
    return validate_config(merge_with_defaults(load_config(CONFIG_PATH)))


def _write_fixture(tmp_path: Path) -> Path:
    # 30 health checks (high volume) + 6 password-spray failures (6 distinct
    # users, one IP) + 40 routine successful logins.
    lines: list[str] = []
    for i in range(40):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-01-15T09:00:{i % 60:02d}Z",
                    "severity": "INFO",
                    "service": "google.cloud.audit",
                    "methodName": "google.auth.login",
                    "outcome": "success",
                    "protoPayload": {
                        "authenticationInfo": {"principalEmail": f"user{i}@example.com"},
                        "requestMetadata": {"callerIp": f"203.0.113.{10 + i % 200}"},
                        "requestId": f"3b2f7f06-0000-4000-8000-00000000000{i}",
                    },
                }
            )
        )
    for i in range(30):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-01-15T09:30:{i % 60:02d}Z",
                    "severity": "INFO",
                    "service": "gke-container",
                    "message": "health check passed",
                }
            )
        )
    for i in range(6):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-01-15T09:40:{i % 60:02d}Z",
                    "severity": "ERROR",
                    "service": "google.cloud.audit",
                    "methodName": "google.auth.login",
                    "outcome": "failure",
                    "status": {"message": "invalid_password"},
                    "protoPayload": {
                        "authenticationInfo": {"principalEmail": f"spray{i}@example.com"},
                        "requestMetadata": {"callerIp": "203.0.113.99"},
                        "requestId": f"3b2f7f06-0001-4000-8000-00000000000{i}",
                    },
                }
            )
        )
    path = tmp_path / "audit.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _run_pipeline(tmp_path: Path) -> list[EventCluster]:
    config = _config()
    normalized: list[NormalizedEvent] = []
    for raw in read_events([str(_write_fixture(tmp_path))], format_hint="auto"):
        event = normalize_event(raw, config)
        template, signature = extract_template_and_signature(event, config)
        event.template = template
        event.signature = signature
        normalized.append(event)
    clusters = group_events(normalized, config)
    return score_clusters(clusters, config)


def test_health_checks_suppressed(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    health = [c for c in clusters if c.category == "system.health"]
    assert len(health) == 1
    assert health[0].count == 30
    assert health[0].recommended_action == "suppress"
    assert "known_health_check" in health[0].reasons


def test_password_spray_alerted(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    failures = [c for c in clusters if c.category == "auth.failure"]
    assert len(failures) == 1
    spray = failures[0]
    assert spray.count == 6
    assert spray.distinct_principals == 6
    assert spray.distinct_ips == 1
    assert spray.recommended_action == "alert"
    assert "multiple_users_failed_from_same_ip" in spray.reasons


def test_routine_successful_login_suppressed(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    successes = [c for c in clusters if c.category == "auth.success"]
    assert len(successes) == 1
    assert successes[0].count == 40
    assert successes[0].recommended_action == "suppress"
    assert "routine_successful_login" in successes[0].reasons
