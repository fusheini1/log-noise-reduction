"""Tests for ``log_noise_reduction.grouper.group_events``."""

from typing import Any

from log_noise_reduction.grouper import group_events
from log_noise_reduction.models import NormalizedEvent

BASE_CONFIG: dict[str, Any] = {"grouping": {}}


def make_event(
    *,
    signature: str = "sig-a",
    template: str = "login success user={email}",
    category: str = "auth.success",
    severity: str = "info",
    service: str = "api",
    outcome: str = "success",
    timestamp: str | None = "2026-01-15T09:00:00.000Z",
    principal: str | None = "alice@example.com",
    ip: str | None = "203.0.113.10",
    request_id: str | None = "req-1",
    fields: dict[str, Any] | None = None,
    message: str = "login success",
) -> NormalizedEvent:
    return NormalizedEvent(
        timestamp=timestamp,
        severity=severity,
        service=service,
        category=category,
        outcome=outcome,
        principal=principal,
        ip=ip,
        request_id=request_id,
        message=message,
        fields=fields or {},
        template=template,
        signature=signature,
    )


def test_groups_identical_templates_into_one_cluster() -> None:
    events = [make_event() for _ in range(4)]
    clusters = group_events(events, BASE_CONFIG)
    assert len(clusters) == 1


def test_counts_events_correctly() -> None:
    events = [make_event() for _ in range(4)]
    clusters = group_events(events, BASE_CONFIG)
    assert clusters[0].count == 4


def test_calculates_first_and_last_seen() -> None:
    events = [
        make_event(timestamp="2026-01-15T09:00:00.000Z"),
        make_event(timestamp="2026-01-15T09:05:00.000Z"),
        make_event(timestamp="2026-01-15T09:10:00.000Z"),
    ]
    cluster = group_events(events, BASE_CONFIG)[0]
    assert cluster.first_seen == "2026-01-15T09:00:00.000Z"
    assert cluster.last_seen == "2026-01-15T09:10:00.000Z"


def test_handles_events_with_missing_timestamps() -> None:
    events = [make_event(timestamp=None), make_event(timestamp=None)]
    cluster = group_events(events, BASE_CONFIG)[0]
    assert cluster.first_seen is None
    assert cluster.last_seen is None


def test_calculates_distinct_principals() -> None:
    events = [
        make_event(principal="alice@example.com"),
        make_event(principal="alice@example.com"),
        make_event(principal="bob@example.com"),
        make_event(principal=None),
    ]
    cluster = group_events(events, BASE_CONFIG)[0]
    assert cluster.distinct_principals == 2


def test_calculates_distinct_ips() -> None:
    events = [
        make_event(ip="203.0.113.10"),
        make_event(ip="203.0.113.10"),
        make_event(ip="198.51.100.5"),
        make_event(ip=None),
    ]
    cluster = group_events(events, BASE_CONFIG)[0]
    assert cluster.distinct_ips == 2


def test_calculates_distinct_request_ids() -> None:
    events = [
        make_event(request_id="req-1"),
        make_event(request_id="req-2"),
        make_event(request_id="req-2"),
        make_event(request_id=None),
    ]
    cluster = group_events(events, BASE_CONFIG)[0]
    assert cluster.distinct_request_ids == 2


def test_limits_sample_events_to_configured_maximum() -> None:
    events = [make_event() for _ in range(10)]
    clusters = group_events(events, BASE_CONFIG)
    assert len(clusters[0].sample_events) == 3


def test_creates_field_summary_with_top_values() -> None:
    events = [
        make_event(fields={"reason": "invalid_password", "method": "password"}),
        make_event(fields={"reason": "invalid_password", "method": "password"}),
        make_event(fields={"reason": "account_locked", "method": "saml"}),
    ]
    cluster = group_events(events, BASE_CONFIG)[0]
    assert cluster.field_summary["reason"] == {"invalid_password": 2, "account_locked": 1}
    assert cluster.field_summary["method"] == {"password": 2, "saml": 1}


def test_limits_field_summary_to_configured_maximum_per_field() -> None:
    events = [make_event(fields={"reason": f"reason_{i}"}) for i in range(20)]
    cluster = group_events(events, BASE_CONFIG)[0]
    assert len(cluster.field_summary["reason"]) == 5


def test_sorts_clusters_by_count_descending() -> None:
    events = [
        make_event(signature="sig-b", template="t-b"),
        make_event(signature="sig-b", template="t-b"),
        make_event(signature="sig-a", template="t-a"),
        make_event(signature="sig-a", template="t-a"),
        make_event(signature="sig-a", template="t-a"),
        make_event(signature="sig-c", template="t-c"),
    ]
    clusters = group_events(events, BASE_CONFIG)
    counts = [cluster.count for cluster in clusters]
    assert counts == sorted(counts, reverse=True)
    assert clusters[0].signature == "sig-a"


def test_sorts_clusters_by_first_seen_ascending_for_ties() -> None:
    events = [
        make_event(signature="sig-a", template="t-a", timestamp="2026-01-15T10:00:00.000Z"),
        make_event(signature="sig-b", template="t-b", timestamp="2026-01-15T09:00:00.000Z"),
    ]
    clusters = group_events(events, BASE_CONFIG)
    assert clusters[0].signature == "sig-b"
    assert clusters[1].signature == "sig-a"


def test_sorts_clusters_by_signature_ascending_for_remaining_ties() -> None:
    events = [
        make_event(signature="sig-b", template="t-b", timestamp="2026-01-15T09:00:00.000Z"),
        make_event(signature="sig-a", template="t-a", timestamp="2026-01-15T09:00:00.000Z"),
    ]
    clusters = group_events(events, BASE_CONFIG)
    assert [cluster.signature for cluster in clusters] == ["sig-a", "sig-b"]


def test_none_timestamps_sort_last_for_ties() -> None:
    events = [
        make_event(signature="sig-a", template="t-a", timestamp=None),
        make_event(signature="sig-b", template="t-b", timestamp="2026-01-15T09:00:00.000Z"),
    ]
    clusters = group_events(events, BASE_CONFIG)
    assert clusters[0].signature == "sig-b"
    assert clusters[1].signature == "sig-a"


def test_handles_empty_input() -> None:
    assert group_events([], BASE_CONFIG) == []


def test_handles_single_event() -> None:
    clusters = group_events([make_event()], BASE_CONFIG)
    assert len(clusters) == 1
    cluster = clusters[0]
    assert cluster.count == 1
    assert cluster.distinct_principals == 1


def test_cluster_id_is_deterministic_and_stable() -> None:
    events = [make_event(), make_event()]
    first = group_events(events, BASE_CONFIG)[0]
    second = group_events(events, BASE_CONFIG)[0]
    assert first.cluster_id == second.cluster_id
    assert first.cluster_id == "sig-a"[:16]


def test_grouping_respects_include_outcome_config() -> None:
    events = [
        make_event(signature="sig-x", template="t-x", outcome="success"),
        make_event(signature="sig-x", template="t-x", outcome="failure"),
    ]
    separated = group_events(events, {"grouping": {"include_outcome": True}})
    assert len(separated) == 2

    merged = group_events(events, {"grouping": {"include_outcome": False}})
    assert len(merged) == 1
    assert merged[0].count == 2


def test_grouping_respects_max_samples_per_cluster_config() -> None:
    events = [make_event() for _ in range(10)]
    clusters = group_events(events, {"grouping": {"max_samples_per_cluster": 1}})
    assert len(clusters[0].sample_events) == 1


def test_grouping_respects_max_field_summary_values_config() -> None:
    events = [make_event(fields={"reason": f"reason_{i}"}) for i in range(20)]
    clusters = group_events(events, {"grouping": {"max_field_summary_values": 2}})
    assert len(clusters[0].field_summary["reason"]) == 2


def test_missing_grouping_section_uses_defaults() -> None:
    events = [make_event() for _ in range(5)]
    clusters = group_events(events, {})
    assert len(clusters[0].sample_events) == 3


def test_initial_scoring_fields_are_neutral() -> None:
    cluster = group_events([make_event()], BASE_CONFIG)[0]
    assert cluster.noise_score == 0.0
    assert cluster.recommended_action == "review"
    assert cluster.reasons == []
    assert cluster.tags == []
