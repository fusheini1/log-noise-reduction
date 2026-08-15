"""Tests for the core data models."""

from log_noise_reduction.models import (
    EventCluster,
    GroupedEventsOutput,
    NormalizedEvent,
    PipelineSummary,
    RawEvent,
)


def test_raw_event_defaults() -> None:
    event = RawEvent()
    assert event.line_number == 0
    assert event.source_file == ""
    assert event.raw == ""
    assert event.parsed is False
    assert event.fields == {}
    assert event.errors == []


def test_normalized_event_defaults() -> None:
    event = NormalizedEvent()
    assert event.timestamp is None
    assert event.severity == "info"
    assert event.service == "unknown"
    assert event.category == "unknown"
    assert event.action == "unknown"
    assert event.outcome == "unknown"
    assert event.principal is None
    assert event.ip is None
    assert event.method is None
    assert event.request_id is None
    assert event.message == ""
    assert event.fields == {}
    assert event.template == ""
    assert event.signature == ""
    assert isinstance(event.raw_event, RawEvent)


def test_event_cluster_defaults() -> None:
    cluster = EventCluster()
    assert cluster.cluster_id == ""
    assert cluster.signature == ""
    assert cluster.template == ""
    assert cluster.category == "unknown"
    assert cluster.severity == "info"
    assert cluster.outcome == "unknown"
    assert cluster.service == "unknown"
    assert cluster.count == 0
    assert cluster.first_seen is None
    assert cluster.last_seen is None
    assert cluster.distinct_principals == 0
    assert cluster.distinct_ips == 0
    assert cluster.distinct_request_ids == 0
    assert cluster.sample_events == []
    assert cluster.field_summary == {}
    assert cluster.noise_score == 0.0
    assert cluster.recommended_action == "review"
    assert cluster.reasons == []
    assert cluster.tags == []


def test_pipeline_summary_defaults() -> None:
    summary = PipelineSummary()
    assert summary.pipeline_version == ""
    assert summary.generated_at == ""
    assert summary.input_files == []
    assert summary.total_lines == 0
    assert summary.parsed_events == 0
    assert summary.malformed_events == 0
    assert summary.ignored_events == 0
    assert summary.cluster_count == 0
    assert summary.suppressed_events == 0
    assert summary.review_events == 0
    assert summary.alert_events == 0
    assert summary.reduction_rate == 0.0


def test_grouped_events_output_defaults() -> None:
    output = GroupedEventsOutput()
    assert output.pipeline_version == ""
    assert output.generated_at == ""
    assert isinstance(output.summary, PipelineSummary)
    assert output.clusters == []


def test_models_accept_explicit_values() -> None:
    raw = RawEvent(line_number=3, source_file="app.log", raw="line", parsed=True)
    assert raw.line_number == 3
    assert raw.source_file == "app.log"
    assert raw.raw == "line"
    assert raw.parsed is True

    cluster = EventCluster(cluster_id="c1", count=42, noise_score=0.75)
    assert cluster.cluster_id == "c1"
    assert cluster.count == 42
    assert cluster.noise_score == 0.75
