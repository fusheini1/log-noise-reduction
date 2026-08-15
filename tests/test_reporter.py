"""Tests for ``log_noise_reduction.reporter``."""

import json
from pathlib import Path
from typing import Any

from log_noise_reduction import __version__
from log_noise_reduction.models import EventCluster, PipelineSummary
from log_noise_reduction.reporter import (
    build_grouped_output,
    build_metrics_dict,
    build_pipeline_summary,
    write_json_output,
    write_markdown_report,
)

CONFIG: dict[str, Any] = {"output": {}}


def make_cluster(
    *,
    signature: str = "sig-a",
    template: str = "t-a",
    category: str = "auth.success",
    severity: str = "info",
    count: int = 3,
    first_seen: str | None = "2026-01-15T09:00:00.000Z",
    action: str = "review",
    reasons: list[str] | None = None,
    sample: dict[str, Any] | None = None,
) -> EventCluster:
    return EventCluster(
        cluster_id=signature[:16],
        signature=signature,
        template=template,
        category=category,
        severity=severity,
        count=count,
        first_seen=first_seen,
        last_seen=first_seen,
        recommended_action=action,
        reasons=reasons or ["unclassified"],
        sample_events=[sample or {"timestamp": first_seen, "category": category}],
        field_summary={},
    )


def make_summary(
    clusters: list[EventCluster],
    *,
    total_lines: int = 10,
    parsed_events: int = 9,
    malformed_events: int = 1,
) -> PipelineSummary:
    return build_pipeline_summary(
        input_files=["a.jsonl"],
        total_lines=total_lines,
        parsed_events=parsed_events,
        malformed_events=malformed_events,
        ignored_events=0,
        clusters=clusters,
        deterministic=True,
    )


def test_output_json_has_required_top_level_keys(tmp_path: Path) -> None:
    clusters = [make_cluster()]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    write_json_output(tmp_path / "out.json", grouped, CONFIG)
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert set(data) == {"pipeline_version", "generated_at", "summary", "clusters"}


def test_summary_contains_required_fields(tmp_path: Path) -> None:
    clusters = [make_cluster()]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    write_json_output(tmp_path / "out.json", grouped, CONFIG)
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert set(data["summary"]) == {
        "input_files",
        "total_lines",
        "parsed_events",
        "malformed_events",
        "ignored_events",
        "cluster_count",
        "suppressed_events",
        "review_events",
        "alert_events",
        "reduction_rate",
        "pipeline_version",
        "generated_at",
    }
    # Pipeline version and deterministic timestamp are embedded too.
    assert data["pipeline_version"] == __version__


def test_deterministic_mode_sets_generated_at(tmp_path: Path) -> None:
    clusters = [make_cluster()]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    assert grouped.generated_at == "1970-01-01T00:00:00Z"
    write_json_output(tmp_path / "out.json", grouped, CONFIG)
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert data["generated_at"] == "1970-01-01T00:00:00Z"


def test_clusters_are_serialized_correctly(tmp_path: Path) -> None:
    clusters = [make_cluster()]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    write_json_output(tmp_path / "out.json", grouped, CONFIG)
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert len(data["clusters"]) == 1
    cluster = data["clusters"][0]
    assert cluster["signature"] == "sig-a"
    assert cluster["count"] == 3
    assert cluster["recommended_action"] == "review"
    assert isinstance(cluster["sample_events"], list)
    # No raw_event objects leak into JSON.
    assert "raw_event" not in json.dumps(data)


def test_json_output_is_valid_utf8(tmp_path: Path) -> None:
    clusters = [make_cluster()]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    path = tmp_path / "out.json"
    write_json_output(path, grouped, CONFIG)
    raw = path.read_bytes()
    raw.decode("utf-8")  # must not raise
    json.loads(raw.decode("utf-8"))


def test_markdown_report_includes_summary_information(tmp_path: Path) -> None:
    clusters = [make_cluster(count=5, action="suppress", reasons=["known_health_check"])]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    report_path = tmp_path / "report.md"
    write_markdown_report(report_path, grouped)
    text = report_path.read_text(encoding="utf-8")
    assert "# Log Noise Reduction Report" in text
    assert "generated_at" in text
    assert "Summary" in text
    assert "Top Clusters by Count" in text
    assert "Suppressed events" in text
    assert "Alert events" in text
    assert "Review events" in text
    assert "Reduction rate" in text
    assert "known_health_check" in text


def test_metrics_dict_includes_required_metrics() -> None:
    clusters = [
        make_cluster(count=3, action="suppress"),
        make_cluster(count=2, action="alert", signature="sig-b"),
        make_cluster(count=1, action="review", signature="sig-c"),
    ]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    metrics = build_metrics_dict(grouped)
    assert set(metrics) == {
        "total_events",
        "parsed_events",
        "malformed_events",
        "cluster_count",
        "suppressed_events",
        "review_events",
        "alert_events",
        "reduction_rate",
    }
    assert metrics["suppressed_events"] == 3
    assert metrics["review_events"] == 1
    assert metrics["alert_events"] == 2


def test_output_is_deterministic_across_runs(tmp_path: Path) -> None:
    clusters = [
        make_cluster(count=3, action="suppress", signature="sig-a"),
        make_cluster(count=1, action="alert", signature="sig-b"),
    ]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    first = tmp_path / "a.json"
    second = tmp_path / "b.json"
    write_json_output(first, grouped, CONFIG)
    write_json_output(second, grouped, CONFIG)
    assert first.read_text(encoding="utf-8") == second.read_text(encoding="utf-8")


def test_reduction_rate_calculated_correctly() -> None:
    clusters = [make_cluster(count=3, action="suppress")]
    summary = build_pipeline_summary(
        input_files=[],
        total_lines=10,
        parsed_events=6,
        malformed_events=0,
        ignored_events=0,
        clusters=clusters,
        deterministic=True,
    )
    assert summary.reduction_rate == round(0.5, 4)


def test_action_event_counts_calculated_correctly() -> None:
    clusters = [
        make_cluster(count=4, action="suppress", signature="sig-a"),
        make_cluster(count=2, action="alert", signature="sig-b"),
        make_cluster(count=1, action="review", signature="sig-c"),
        make_cluster(count=1, action="review", signature="sig-d"),
    ]
    summary = build_pipeline_summary(
        input_files=[],
        total_lines=10,
        parsed_events=8,
        malformed_events=0,
        ignored_events=0,
        clusters=clusters,
        deterministic=True,
    )
    assert summary.suppressed_events == 4
    assert summary.review_events == 2
    assert summary.alert_events == 2


def test_clusters_sorted_by_count_descending(tmp_path: Path) -> None:
    clusters = [
        make_cluster(count=1, signature="sig-c", first_seen="2026-01-15T09:00:00.000Z"),
        make_cluster(count=5, signature="sig-a", first_seen="2026-01-15T09:00:00.000Z"),
        make_cluster(count=3, signature="sig-b", first_seen="2026-01-15T09:00:00.000Z"),
    ]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    counts = [cluster.count for cluster in grouped.clusters]
    assert counts == sorted(counts, reverse=True)


def test_empty_clusters_produce_valid_output(tmp_path: Path) -> None:
    grouped = build_grouped_output(make_summary([]), [], deterministic=True)
    write_json_output(tmp_path / "out.json", grouped, CONFIG)
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert data["clusters"] == []
    assert data["summary"]["cluster_count"] == 0


def test_include_samples_false_empties_samples(tmp_path: Path) -> None:
    clusters = [make_cluster()]
    grouped = build_grouped_output(make_summary(clusters), clusters, deterministic=True)
    write_json_output(tmp_path / "out.json", grouped, {"output": {"include_samples": False}})
    data = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert data["clusters"][0]["sample_events"] == []
