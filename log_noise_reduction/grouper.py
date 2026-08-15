"""Event grouping and clustering.

Groups normalized events by template signature (plus outcome when configured)
and produces :class:`EventCluster` objects with counts, first/last seen
timestamps, distinct-value statistics, sample events, and field summaries.
Noise scoring is deliberately left at its neutral defaults here — it arrives
in Step 6.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from .models import EventCluster, NormalizedEvent

#: Grouping configuration defaults, mirrored by config.py / config/default.json.
DEFAULT_GROUPING_CONFIG: dict[str, Any] = {
    "keys": ["signature", "category", "severity", "service"],
    "include_outcome": True,
    "max_samples_per_cluster": 3,
    "max_field_summary_values": 5,
}

#: Event fields summarized with top-value counts in ``field_summary``.
SUMMARY_FIELDS = ("reason", "method", "status", "outcome")

#: Prefix used to build a compact, deterministic ``cluster_id`` from the signature.
CLUSTER_ID_PREFIX_LENGTH = 16


def _grouping_config(config: dict[str, Any]) -> dict[str, Any]:
    """Return validated grouping settings (defaults for anything missing)."""
    section = config.get("grouping")
    if not isinstance(section, dict):
        section = {}
    result = dict(DEFAULT_GROUPING_CONFIG)
    for key in DEFAULT_GROUPING_CONFIG:
        if key in section:
            result[key] = section[key]
    return result


def _build_field_summary(
    events: list[NormalizedEvent],
    summary_fields: tuple[str, ...],
    max_values: int,
) -> dict[str, dict[str, int]]:
    """Count top values per summary field across all events in the cluster."""
    counters: dict[str, dict[str, int]] = {}
    for event in events:
        for field in summary_fields:
            value = event.fields.get(field)
            if value is None:
                continue
            key = str(value)
            counts = counters.setdefault(field, {})
            counts[key] = counts.get(key, 0) + 1
    summary: dict[str, dict[str, int]] = {}
    for field, counts in counters.items():
        top = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:max_values]
        summary[field] = dict(top)
    return summary


def _sample_dict(event: NormalizedEvent) -> dict[str, Any]:
    """Privacy-safe sample representation of one event."""
    return {
        "timestamp": event.timestamp,
        "severity": event.severity,
        "category": event.category,
        "principal": event.principal,
        "ip": event.ip,
        "message": event.message,
        "template": event.template,
    }


def group_events(
    events: Iterable[NormalizedEvent],
    config: dict[str, Any],
) -> list[EventCluster]:
    """Group normalized events into clusters.

    Events are grouped by signature (and by outcome when
    ``grouping.include_outcome`` is enabled, keeping e.g. success and failure
    of the same template in separate clusters). Clusters are returned sorted
    by count descending, then first_seen ascending (``None`` last), then
    signature ascending. Empty input yields an empty list.
    """
    settings = _grouping_config(config)
    include_outcome = bool(settings["include_outcome"])
    max_samples = int(settings["max_samples_per_cluster"])
    max_summary_values = int(settings["max_field_summary_values"])

    buckets: dict[tuple[str, str], list[NormalizedEvent]] = {}
    for event in events:
        key: tuple[str, str] = (
            event.signature,
            event.outcome if include_outcome else "",
        )
        buckets.setdefault(key, []).append(event)

    clusters: list[EventCluster] = []
    for (signature, _outcome), members in buckets.items():
        first = members[0]
        timestamps = [e.timestamp for e in members if e.timestamp]
        first_seen = min(timestamps) if timestamps else None
        last_seen = max(timestamps) if timestamps else None
        cluster = EventCluster(
            cluster_id=signature[:CLUSTER_ID_PREFIX_LENGTH],
            signature=signature,
            template=first.template,
            category=first.category,
            severity=first.severity,
            outcome=first.outcome,
            service=first.service,
            count=len(members),
            first_seen=first_seen,
            last_seen=last_seen,
            distinct_principals=len({e.principal for e in members if e.principal}),
            distinct_ips=len({e.ip for e in members if e.ip}),
            distinct_request_ids=len({e.request_id for e in members if e.request_id}),
            sample_events=[_sample_dict(e) for e in members[:max_samples]],
            field_summary=_build_field_summary(members, SUMMARY_FIELDS, max_summary_values),
        )
        clusters.append(cluster)

    clusters.sort(
        key=lambda c: (
            -c.count,
            c.first_seen if c.first_seen is not None else "\uffff",
            c.signature,
        )
    )
    return clusters
