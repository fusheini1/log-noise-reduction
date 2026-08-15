"""Core data models for the log noise reduction pipeline.

These dataclasses are the shared vocabulary of the pipeline: raw input
events, normalized events, output clusters, and summary statistics.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class RawEvent:
    """A single raw line read from an input source."""

    line_number: int = 0
    source_file: str = ""
    raw: str = ""
    parsed: bool = False
    fields: dict[str, Any] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


@dataclass
class NormalizedEvent:
    """A log line after normalization into structured fields."""

    timestamp: str | None = None
    severity: str = "info"
    service: str = "unknown"
    category: str = "unknown"
    action: str = "unknown"
    outcome: str = "unknown"
    principal: str | None = None
    ip: str | None = None
    method: str | None = None
    request_id: str | None = None
    message: str = ""
    fields: dict[str, Any] = field(default_factory=dict)
    template: str = ""
    signature: str = ""
    raw_event: RawEvent = field(default_factory=RawEvent)


@dataclass
class EventCluster:
    """A group of normalized events sharing a common signature."""

    cluster_id: str = ""
    signature: str = ""
    template: str = ""
    category: str = "unknown"
    severity: str = "info"
    outcome: str = "unknown"
    service: str = "unknown"
    count: int = 0
    first_seen: str | None = None
    last_seen: str | None = None
    distinct_principals: int = 0
    distinct_ips: int = 0
    distinct_request_ids: int = 0
    sample_events: list[dict[str, Any]] = field(default_factory=list)
    field_summary: dict[str, Any] = field(default_factory=dict)
    noise_score: float = 0.0
    recommended_action: str = "review"
    reasons: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class PipelineSummary:
    """Aggregate statistics for a pipeline run."""

    pipeline_version: str = ""
    generated_at: str = ""
    input_files: list[str] = field(default_factory=list)
    total_lines: int = 0
    parsed_events: int = 0
    malformed_events: int = 0
    ignored_events: int = 0
    cluster_count: int = 0
    suppressed_events: int = 0
    review_events: int = 0
    alert_events: int = 0
    reduction_rate: float = 0.0


@dataclass
class GroupedEventsOutput:
    """Top-level output document of the grouping stage."""

    pipeline_version: str = ""
    generated_at: str = ""
    summary: PipelineSummary = field(default_factory=PipelineSummary)
    clusters: list[EventCluster] = field(default_factory=list)
