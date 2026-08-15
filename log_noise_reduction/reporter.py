"""Output reporting for the pipeline.

Assembles :class:`GroupedEventsOutput`, writes it as UTF-8 JSON (deterministic
ordering when requested), renders a human-readable Markdown report, and
extracts a flat metrics dictionary. No Python objects leak into JSON output.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

from . import __version__
from .models import EventCluster, GroupedEventsOutput, PipelineSummary

DETERMINISTIC_GENERATED_AT = "1970-01-01T00:00:00Z"

#: Output configuration defaults, mirrored by config.py / config/default.json.
DEFAULT_OUTPUT_CONFIG: dict[str, Any] = {
    "indent": 2,
    "sort_keys": True,
    "include_samples": True,
    "max_samples_per_cluster": 3,
}


def _utc_now() -> str:
    """Current UTC time in the project's ISO 8601 millisecond format."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _sort_key(cluster: EventCluster) -> tuple[int, str, str]:
    return (
        -cluster.count,
        cluster.first_seen if cluster.first_seen is not None else "\uffff",
        cluster.signature,
    )


def _serializable(value: Any) -> Any:
    """Recursively convert dataclass objects to JSON-serializable primitives."""
    if isinstance(value, dict):
        return {key: _serializable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serializable(item) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if hasattr(value, "__dataclass_fields__"):
        return _serializable(asdict(value))
    return str(value)


def _cluster_dict(cluster: EventCluster, include_samples: bool) -> dict[str, Any]:
    data = cast(dict[str, Any], _serializable(cluster))
    if not include_samples:
        data["sample_events"] = []
    for sample in data.get("sample_events", []):
        sample.pop("raw_event", None)
    return data


def build_pipeline_summary(
    input_files: list[str],
    total_lines: int,
    parsed_events: int,
    malformed_events: int,
    ignored_events: int,
    clusters: list[EventCluster],
    deterministic: bool = False,
) -> PipelineSummary:
    """Aggregate cluster statistics into a :class:`PipelineSummary`."""
    suppressed_events = sum(c.count for c in clusters if c.recommended_action == "suppress")
    review_events = sum(c.count for c in clusters if c.recommended_action == "review")
    alert_events = sum(c.count for c in clusters if c.recommended_action == "alert")
    total_events = parsed_events + malformed_events + ignored_events
    reduction_rate = (suppressed_events / total_events) if total_events else 0.0
    return PipelineSummary(
        pipeline_version=__version__,
        generated_at=DETERMINISTIC_GENERATED_AT if deterministic else _utc_now(),
        input_files=list(input_files),
        total_lines=total_lines,
        parsed_events=parsed_events,
        malformed_events=malformed_events,
        ignored_events=ignored_events,
        cluster_count=len(clusters),
        suppressed_events=suppressed_events,
        review_events=review_events,
        alert_events=alert_events,
        reduction_rate=round(reduction_rate, 4),
    )


def build_grouped_output(
    summary: PipelineSummary,
    clusters: list[EventCluster],
    deterministic: bool = False,
) -> GroupedEventsOutput:
    """Assemble the final grouped output document (clusters sorted)."""
    sorted_clusters = sorted(clusters, key=_sort_key)
    generated_at = DETERMINISTIC_GENERATED_AT if deterministic else _utc_now()
    return GroupedEventsOutput(
        pipeline_version=__version__,
        generated_at=generated_at,
        summary=summary,
        clusters=sorted_clusters,
    )


def _output_config(config: dict[str, Any] | None) -> dict[str, Any]:
    if not config:
        return dict(DEFAULT_OUTPUT_CONFIG)
    section = config.get("output")
    if not isinstance(section, dict):
        section = {}
    result = dict(DEFAULT_OUTPUT_CONFIG)
    for key in DEFAULT_OUTPUT_CONFIG:
        if key in section:
            result[key] = section[key]
    return result


def write_json_output(
    output_path: Path,
    grouped_output: GroupedEventsOutput,
    config: dict[str, Any] | None = None,
) -> None:
    """Write the grouped output as UTF-8 JSON (indent=2 by default)."""
    settings = _output_config(config)
    indent = int(settings["indent"])
    sort_keys = bool(settings["sort_keys"])
    include_samples = bool(settings["include_samples"])
    data = _serializable(grouped_output)
    data["clusters"] = [
        _cluster_dict(cluster, include_samples) for cluster in grouped_output.clusters
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(data, indent=indent, sort_keys=sort_keys, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )


def build_metrics_dict(grouped_output: GroupedEventsOutput) -> dict[str, Any]:
    """Return the flat metrics dictionary for the grouped output."""
    summary = grouped_output.summary
    return {
        "total_events": summary.parsed_events + summary.malformed_events + summary.ignored_events,
        "parsed_events": summary.parsed_events,
        "malformed_events": summary.malformed_events,
        "cluster_count": summary.cluster_count,
        "suppressed_events": summary.suppressed_events,
        "review_events": summary.review_events,
        "alert_events": summary.alert_events,
        "reduction_rate": summary.reduction_rate,
    }


def write_markdown_report(
    report_path: Path,
    grouped_output: GroupedEventsOutput,
) -> None:
    """Write a human-readable Markdown report of the grouped output."""
    summary = grouped_output.summary
    lines: list[str] = []
    lines.append("# Log Noise Reduction Report")
    lines.append("")
    lines.append(f"- **generated_at:** {grouped_output.generated_at}")
    lines.append(f"- **pipeline_version:** {grouped_output.pipeline_version}")
    lines.append(f"- **input_files:** {', '.join(summary.input_files) or '—'}")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| Total lines | {summary.total_lines} |")
    lines.append(f"| Parsed events | {summary.parsed_events} |")
    lines.append(f"| Malformed events | {summary.malformed_events} |")
    lines.append(f"| Ignored events | {summary.ignored_events} |")
    lines.append(f"| Clusters | {summary.cluster_count} |")
    lines.append(f"| Suppressed events | {summary.suppressed_events} |")
    lines.append(f"| Review events | {summary.review_events} |")
    lines.append(f"| Alert events | {summary.alert_events} |")
    lines.append(f"| Reduction rate | {summary.reduction_rate:.2%} |")
    lines.append("")
    lines.append("## Top Clusters by Count")
    lines.append("")
    lines.append("| # | Category | Severity | Action | Count | Template |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for idx, cluster in enumerate(grouped_output.clusters[:10], 1):
        raw_template = cluster.template
        template = raw_template if len(raw_template) <= 60 else raw_template[:57] + "..."
        lines.append(
            f"| {idx} | {cluster.category} | {cluster.severity} | "
            f"{cluster.recommended_action} | {cluster.count} | `{template}` |"
        )
    lines.append("")
    reasons: dict[str, int] = {}
    for cluster in grouped_output.clusters:
        for reason in cluster.reasons:
            reasons[reason] = reasons.get(reason, 0) + 1
    lines.append("## Top Reasons")
    lines.append("")
    lines.append("| Reason | Clusters |")
    lines.append("| --- | --- |")
    if reasons:
        for reason, count in sorted(reasons.items(), key=lambda item: (-item[1], item[0]))[:10]:
            lines.append(f"| {reason} | {count} |")
    else:
        lines.append("| — | 0 |")
    lines.append("")

    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text("\n".join(lines), encoding="utf-8")
