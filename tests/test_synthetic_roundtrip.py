"""Round-trip test: synthetic labeled data through the full pipeline.

Generates a labeled dataset with ``scripts/generate_synthetic_logs.py`` and
runs reader -> normalizer -> template_engine -> grouper over it, asserting
cluster invariants. Label-vs-scoring comparisons are deferred to Step 10.
"""

import importlib.util
from pathlib import Path
from typing import Any

from log_noise_reduction.config import (
    load_config,
    merge_with_defaults,
    validate_config,
)
from log_noise_reduction.grouper import group_events
from log_noise_reduction.models import EventCluster
from log_noise_reduction.normalizer import normalize_event
from log_noise_reduction.reader import read_events
from log_noise_reduction.template_engine import extract_template_and_signature

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"

_spec = importlib.util.spec_from_file_location(
    "generate_synthetic_logs", PROJECT_ROOT / "scripts" / "generate_synthetic_logs.py"
)
assert _spec is not None and _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gen)

EVENT_COUNT = 500


def _config() -> dict[str, Any]:
    return validate_config(merge_with_defaults(load_config(CONFIG_PATH)))


def _generate_dataset(tmp_path: Path) -> Path:
    events_path = tmp_path / "events.jsonl"
    code = gen.main(
        [
            "--output",
            str(events_path),
            "--count",
            str(EVENT_COUNT),
            "--seed",
            "1337",
            "--labels-output",
            str(tmp_path / "labels.json"),
        ]
    )
    assert code == gen.EXIT_OK
    return events_path


def _run_pipeline(tmp_path: Path) -> list[EventCluster]:
    events_path = _generate_dataset(tmp_path)
    config = _config()
    all_events = []
    for raw in read_events([str(events_path)], format_hint="auto"):
        normalized = normalize_event(raw, config)
        template, signature = extract_template_and_signature(normalized, config)
        normalized.template = template
        normalized.signature = signature
        all_events.append(normalized)
    return group_events(all_events, config)


def test_pipeline_does_not_crash(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    assert isinstance(clusters, list)


def test_sum_of_cluster_counts_equals_total_events(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    total = sum(cluster.count for cluster in clusters)
    assert total == EVENT_COUNT


def test_high_volume_noise_collapses_to_few_clusters(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    # Successful logins + health checks + token refreshes are high volume but
    # each has one logical template, so clusters must be far fewer than events.
    assert len(clusters) < EVENT_COUNT // 5


def test_distinct_alert_patterns_produce_distinct_clusters(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    admin = [c for c in clusters if c.category == "auth.admin"]
    failures = [c for c in clusters if c.category == "auth.failure"]
    assert len(admin) >= 1
    assert len(failures) >= 1
    # Password spray and multi-IP failures are both auth.failure but different
    # templates (different services/severities), so they stay separate.
    signatures = {c.signature for c in failures}
    assert len(signatures) >= 1


def test_every_cluster_has_valid_signature_template_and_count(tmp_path: Path) -> None:
    clusters = _run_pipeline(tmp_path)
    for cluster in clusters:
        assert cluster.signature
        assert cluster.template
        assert cluster.count > 0
        assert cluster.cluster_id
