"""Integration tests: reader -> normalizer -> template_engine -> grouper ->
scorer -> reporter.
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
from log_noise_reduction.reporter import (
    build_grouped_output,
    build_metrics_dict,
    build_pipeline_summary,
    write_json_output,
    write_markdown_report,
)
from log_noise_reduction.scorer import score_clusters
from log_noise_reduction.template_engine import extract_template_and_signature

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "default.json"


def _config() -> dict[str, Any]:
    return validate_config(merge_with_defaults(load_config(CONFIG_PATH)))


def _write_fixture(tmp_path: Path) -> Path:
    lines: list[str] = []
    # 30 health checks + 6 password-spray failures (6 users, 1 IP).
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


def _run_pipeline(tmp_path: Path) -> tuple[list[EventCluster], int, int]:
    config = _config()
    source = _write_fixture(tmp_path)
    normalized: list[NormalizedEvent] = []
    total_lines = parsed = 0
    for raw in read_events([str(source)], format_hint="auto"):
        total_lines += 1
        event = normalize_event(raw, config)
        template, signature = extract_template_and_signature(event, config)
        event.template = template
        event.signature = signature
        normalized.append(event)
        if raw.parsed:
            parsed += 1
    clusters = group_events(normalized, config)
    score_clusters(clusters, config)
    return clusters, total_lines, parsed


def _write_outputs(
    tmp_path: Path,
    clusters: list[EventCluster],
    total_lines: int,
    parsed: int,
) -> tuple[Path, Path]:
    config = _config()
    summary = build_pipeline_summary(
        input_files=["audit.jsonl"],
        total_lines=total_lines,
        parsed_events=parsed,
        malformed_events=total_lines - parsed,
        ignored_events=0,
        clusters=clusters,
        deterministic=True,
    )
    grouped = build_grouped_output(summary, clusters, deterministic=True)
    json_path = tmp_path / "grouped_events.json"
    md_path = tmp_path / "report.md"
    write_json_output(json_path, grouped, config)
    write_markdown_report(md_path, grouped)
    return json_path, md_path


def test_grouped_events_output_is_valid_json(tmp_path: Path) -> None:
    clusters, total, parsed = _run_pipeline(tmp_path)
    json_path, _ = _write_outputs(tmp_path, clusters, total, parsed)
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert set(data) == {"pipeline_version", "generated_at", "summary", "clusters"}
    assert data["generated_at"] == "1970-01-01T00:00:00Z"


def test_summary_fields_are_correct(tmp_path: Path) -> None:
    clusters, total, parsed = _run_pipeline(tmp_path)
    json_path, _ = _write_outputs(tmp_path, clusters, total, parsed)
    summary = json.loads(json_path.read_text(encoding="utf-8"))["summary"]
    assert summary["total_lines"] == total
    assert summary["parsed_events"] == parsed
    assert summary["cluster_count"] == len(clusters)
    # Health checks (30) are suppressed; the spray (6) is alerted.
    assert summary["suppressed_events"] == 30
    assert summary["alert_events"] == 6
    assert summary["reduction_rate"] == round(30 / total, 4)


def test_clusters_sorted_correctly(tmp_path: Path) -> None:
    clusters, total, parsed = _run_pipeline(tmp_path)
    json_path, _ = _write_outputs(tmp_path, clusters, total, parsed)
    data = json.loads(json_path.read_text(encoding="utf-8"))
    counts = [c["count"] for c in data["clusters"]]
    assert counts == sorted(counts, reverse=True)
    assert counts[0] == 30


def test_markdown_report_generated(tmp_path: Path) -> None:
    clusters, total, parsed = _run_pipeline(tmp_path)
    _, md_path = _write_outputs(tmp_path, clusters, total, parsed)
    text = md_path.read_text(encoding="utf-8")
    assert "# Log Noise Reduction Report" in text
    assert "known_health_check" in text
    assert "multiple_users_failed_from_same_ip" in text


def test_metrics_dict_is_correct(tmp_path: Path) -> None:
    clusters, total, parsed = _run_pipeline(tmp_path)
    summary = build_pipeline_summary(
        input_files=["audit.jsonl"],
        total_lines=total,
        parsed_events=parsed,
        malformed_events=total - parsed,
        ignored_events=0,
        clusters=clusters,
        deterministic=True,
    )
    grouped = build_grouped_output(summary, clusters, deterministic=True)
    metrics = build_metrics_dict(grouped)
    assert metrics["total_events"] == total
    assert metrics["cluster_count"] == len(clusters)
    assert metrics["suppressed_events"] == 30
    assert metrics["alert_events"] == 6
    assert metrics["reduction_rate"] == round(30 / total, 4)
