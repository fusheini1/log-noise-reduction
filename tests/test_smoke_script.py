"""Tests for the developer smoke script (``scripts/smoke_template_pipeline.py``).

The script is a developer/diagnostic tool: reader -> normalizer -> template
engine over ``config/default.json``, with an optional privacy-safe per-event
JSONL debug output. These tests exercise ``main()`` directly (not via
subprocess) for speed and coverage of every exit code.
"""

import importlib.util
import json
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any, cast

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "smoke_template_pipeline.py"
CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"

_spec = importlib.util.spec_from_file_location("smoke_template_pipeline", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke)

# Sensitive values that must never appear in the debug output. Template
# *placeholders* like ``{email}`` or ``{ip}`` are fine (they carry no data);
# these are the actual high-cardinality values from the synthetic dataset.
FORBIDDEN_VALUES = [
    "@example.com",
    "@proj.iam.gserviceaccount.com",
    "203.0.113.",
    "3b2f7f06-",  # request IDs
]


def _run(
    tmp_path: Path,
    *extra: str,
) -> int:
    """Run ``main()`` with the default config and built-in data in tmp_path."""
    argv = [
        "--deterministic",
        "--config",
        str(CONFIG_PATH),
        "--output",
        str(tmp_path / "summary.json"),
        *extra,
    ]
    return cast(int, smoke.main(argv))


def _summary(tmp_path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((tmp_path / "summary.json").read_text(encoding="utf-8")))


def test_runs_successfully_with_synthetic_data(tmp_path: Path) -> None:
    assert _run(tmp_path) == smoke.EXIT_OK


def test_writes_expected_summary_structure(tmp_path: Path) -> None:
    _run(tmp_path)
    summary = _summary(tmp_path)
    assert set(summary) == {
        "generated_at",
        "config_file",
        "input_source",
        "template_mode",
        "events_output",
        "clusters_output",
        "report_output",
        "summary",
        "signature_counts",
        "template_counts",
        "category_counts",
        "severity_counts",
    }
    inner = summary["summary"]
    assert set(inner) == {
        "total_events",
        "parsed_events",
        "malformed_events",
        "unique_templates",
        "unique_signatures",
        "skipped_events",
    }
    # ``cluster_count`` is added only when --clusters-output is used.
    assert "cluster_count" not in inner
    assert inner["total_events"] == inner["parsed_events"] + inner["malformed_events"]
    assert inner["malformed_events"] >= 1
    assert summary["events_output"] is None


def test_deterministic_mode_pins_generated_at(tmp_path: Path) -> None:
    _run(tmp_path)
    assert _summary(tmp_path)["generated_at"] == "1970-01-01T00:00:00Z"


def test_no_events_output_written_without_flag(tmp_path: Path) -> None:
    _run(tmp_path)
    events_path = tmp_path / "events.jsonl"
    assert not events_path.exists()


def test_events_output_created_when_requested(tmp_path: Path) -> None:
    events_path = tmp_path / "debug" / "events.jsonl"
    assert _run(tmp_path, "--events-output", str(events_path)) == smoke.EXIT_OK
    assert events_path.is_file()
    lines = events_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) > 0
    for line in lines:
        json.loads(line)


def test_events_output_lines_contain_only_allowed_fields(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path))
    for line in events_path.read_text(encoding="utf-8").strip().splitlines():
        record = json.loads(line)
        assert set(record) <= smoke.DEBUG_ALLOWED_FIELDS


def test_events_output_has_no_forbidden_sensitive_fields(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path))
    raw_text = events_path.read_text(encoding="utf-8")
    for value in FORBIDDEN_VALUES:
        assert value not in raw_text


def test_malformed_events_included_with_parsed_false(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path))
    records = [
        json.loads(line) for line in events_path.read_text(encoding="utf-8").strip().splitlines()
    ]
    malformed = [r for r in records if not r["parsed"]]
    assert len(malformed) >= 1
    for record in malformed:
        assert record["template"] is None
        assert record["signature"] is None
        assert "error" in record


def test_valid_events_have_non_null_template_and_signature(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path))
    records = [
        json.loads(line) for line in events_path.read_text(encoding="utf-8").strip().splitlines()
    ]
    valid = [r for r in records if r["parsed"]]
    assert len(valid) >= 1
    for record in valid:
        assert record["template"] is not None
        assert record["signature"] is not None


def test_summary_includes_events_output_when_used(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path))
    assert _summary(tmp_path)["events_output"] == str(events_path)


def test_exit_zero_on_success(tmp_path: Path) -> None:
    assert _run(tmp_path) == 0


def test_exit_two_for_invalid_config(tmp_path: Path) -> None:
    bad_config = tmp_path / "bad.json"
    bad_config.write_text(json.dumps({"templates": {"mode": "bogus"}}), encoding="utf-8")
    code = cast(
        int,
        smoke.main(
            [
                "--deterministic",
                "--config",
                str(bad_config),
                "--output",
                str(tmp_path / "summary.json"),
            ]
        ),
    )
    assert code == smoke.EXIT_CONFIG_ERROR


def test_exit_one_for_missing_input_file(tmp_path: Path) -> None:
    code = cast(
        int,
        smoke.main(
            [
                "--deterministic",
                "--config",
                str(CONFIG_PATH),
                "--input",
                str(tmp_path / "does-not-exist.log"),
                "--output",
                str(tmp_path / "summary.json"),
            ]
        ),
    )
    assert code == smoke.EXIT_INPUT_ERROR


def _records(events_path: Path) -> list[dict[str, Any]]:
    return [
        cast(dict[str, Any], json.loads(line))
        for line in events_path.read_text(encoding="utf-8").strip().splitlines()
    ]


def test_default_debug_output_excludes_message_and_fields(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path))
    for record in _records(events_path):
        assert "message" not in record
        assert "fields" not in record


def test_debug_include_message_adds_message_and_fields(tmp_path: Path, capsys) -> None:
    events_path = tmp_path / "events.jsonl"
    assert (
        _run(tmp_path, "--events-output", str(events_path), "--debug-include-message")
        == smoke.EXIT_OK
    )
    records = _records(events_path)
    assert len(records) > 0
    valid = [r for r in records if r["parsed"]]
    assert len(valid) > 0
    for record in valid:
        assert "message" in record
        assert "fields" in record


def test_debug_include_message_warns_on_stderr(tmp_path: Path, capsys) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path), "--debug-include-message")
    captured = capsys.readouterr()
    assert "--debug-include-message is enabled" in captured.err


def test_no_warning_without_debug_flag(tmp_path: Path, capsys) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--events-output", str(events_path))
    captured = capsys.readouterr()
    assert "WARNING" not in captured.err


def test_benchmark_mode_reports_json(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv(smoke.BENCHMARK_SIZE_ENV, "500")
    assert smoke.main(["--benchmark"]) == smoke.EXIT_OK
    report = cast(dict[str, Any], json.loads(capsys.readouterr().out))
    assert report["mode"] == "benchmark"
    assert report["total_events"] == 500
    assert report["elapsed_seconds"] > 0
    assert report["events_per_second"] > 0
    assert report["unique_templates"] >= 1
    assert report["unique_signatures"] >= 1
    assert "unique_clusters" in report
    assert isinstance(report["unique_clusters"], int)
    assert report["unique_clusters"] >= 0


def test_benchmark_ignores_output_flags(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv(smoke.BENCHMARK_SIZE_ENV, "100")
    summary = tmp_path / "summary.json"
    events_path = tmp_path / "events.jsonl"
    code = cast(
        int,
        smoke.main(
            [
                "--benchmark",
                "--output",
                str(summary),
                "--events-output",
                str(events_path),
            ]
        ),
    )
    assert code == smoke.EXIT_OK
    assert not summary.exists()
    assert not events_path.exists()
    report = cast(dict[str, Any], json.loads(capsys.readouterr().out))
    assert report["total_events"] == 100
    assert report["unique_clusters"] >= 1


def test_benchmark_size_env_cleaned_up(monkeypatch) -> None:
    # The env var set in benchmark tests must not leak into other tests.
    assert os.environ.get(smoke.BENCHMARK_SIZE_ENV) is None


def test_limit_processes_exactly_n_events(tmp_path: Path) -> None:
    _run(tmp_path, "--limit", "5")
    summary = _summary(tmp_path)
    inner = summary["summary"]
    assert inner["total_events"] == 5
    # The built-in synthetic dataset has 11 events, so 6 are skipped.
    assert inner["skipped_events"] == 6


def test_limit_unreached_skipped_is_zero(tmp_path: Path) -> None:
    _run(tmp_path, "--limit", "100")
    inner = _summary(tmp_path)["summary"]
    assert inner["total_events"] == 11
    assert inner["skipped_events"] == 0


def test_limit_applies_to_events_output(tmp_path: Path) -> None:
    events_path = tmp_path / "events.jsonl"
    _run(tmp_path, "--limit", "5", "--events-output", str(events_path))
    records = _records(events_path)
    assert len(records) == 5
    assert _summary(tmp_path)["summary"]["skipped_events"] == 6


def test_limit_ignored_by_benchmark(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setenv(smoke.BENCHMARK_SIZE_ENV, "100")
    code = cast(int, smoke.main(["--benchmark", "--limit", "5"]))
    assert code == smoke.EXIT_OK
    report = cast(dict[str, Any], json.loads(capsys.readouterr().out))
    assert report["total_events"] == 100


@pytest.mark.parametrize("bad", ["0", "-3"])
def test_invalid_limit_exits_two(tmp_path: Path, bad: str) -> None:
    code = cast(
        int,
        smoke.main(
            [
                "--deterministic",
                "--config",
                str(CONFIG_PATH),
                "--output",
                str(tmp_path / "summary.json"),
                "--limit",
                bad,
            ]
        ),
    )
    assert code == smoke.EXIT_CONFIG_ERROR


def test_limit_streams_over_large_generator_without_materializing(tmp_path: Path) -> None:
    """The bounded window is materialized, the skip counter is accurate, and
    no exception occurs even though the source yields far more than the limit."""

    def huge_source(n: int) -> Iterator[Any]:
        for i in range(n):
            yield smoke.RawEvent(
                line_number=i + 1,
                source_file="mock",
                raw=f"line {i}",
                parsed=True,
                fields={},
                errors=[],
            )

    bounded, skipped = smoke._stream_events(huge_source(10_000), 5)
    assert len(list(bounded)) == 5
    assert skipped == 10_000 - 5


def test_sample_prints_one_representative_event_per_template(tmp_path: Path, capsys) -> None:
    assert _run(tmp_path, "--sample", "--output", str(tmp_path / "summary.json")) == smoke.EXIT_OK
    out = capsys.readouterr().out
    assert "=== TEMPLATE SAMPLES ===" in out
    assert "Template:" in out
    assert "Count:" in out
    # The synthetic set has 6 unique templates -> 6 sample blocks.
    assert out.count("Signature:") == 6


def test_sample_requires_output(tmp_path: Path, capsys) -> None:
    code = cast(
        int,
        smoke.main(
            [
                "--deterministic",
                "--config",
                str(CONFIG_PATH),
                "--sample",
            ]
        ),
    )
    assert code == smoke.EXIT_CONFIG_ERROR
    assert "--sample requires --output" in capsys.readouterr().err


def test_sample_with_events_output_writes_limited_records(tmp_path: Path, capsys) -> None:
    events_path = tmp_path / "events.jsonl"
    assert (
        _run(
            tmp_path,
            "--sample",
            "--output",
            str(tmp_path / "summary.json"),
            "--limit",
            "3",
            "--events-output",
            str(events_path),
        )
        == smoke.EXIT_OK
    )
    out = capsys.readouterr().out
    assert "=== TEMPLATE SAMPLES ===" in out
    assert len(_records(events_path)) == 3


def _sample_counts(out: str) -> list[int]:
    return [
        int(line.split(":", 1)[1].strip()) for line in out.splitlines() if line.startswith("Count:")
    ]


def _sample_blocks(out: str) -> list[str]:
    """Return the sample blocks (after the header), split on blank lines."""
    samples_section = out.split("=== TEMPLATE SAMPLES ===", 1)[1]
    return [block for block in samples_section.split("\n\n") if block.strip()]


def test_sample_without_top_preserves_first_encountered_order(tmp_path: Path, capsys) -> None:
    assert _run(tmp_path, "--sample", "--output", str(tmp_path / "summary.json")) == smoke.EXIT_OK
    out = capsys.readouterr().out
    # Synthetic set: auth.success (3) is encountered first, then auth.failure (2).
    counts = _sample_counts(out)
    assert counts == [3, 2, 2, 2, 1, 1]
    # First block category is auth.success (first encountered), even though a
    # later block has the same or lower count.
    blocks = _sample_blocks(out)
    assert blocks[0].startswith("[1] auth.success")


def test_sample_with_top_sorts_by_count_descending(tmp_path: Path, capsys) -> None:
    assert (
        _run(
            tmp_path,
            "--sample",
            "--top",
            "--output",
            str(tmp_path / "summary.json"),
        )
        == smoke.EXIT_OK
    )
    out = capsys.readouterr().out
    counts = _sample_counts(out)
    assert counts == sorted(counts, reverse=True)
    assert counts == [3, 2, 2, 2, 1, 1]
    blocks = _sample_blocks(out)
    assert blocks[0].startswith("[1] auth.success")
    # Ties at count 2 are broken by template ascending: auth.token before
    # auth.failure before system.health.
    assert blocks[1].startswith("[2] auth.token")
    assert blocks[2].startswith("[3] auth.failure")
    assert blocks[3].startswith("[4] system.health")


def test_top_without_sample_warns_and_does_not_crash(tmp_path: Path, capsys) -> None:
    assert _run(tmp_path, "--top") == smoke.EXIT_OK
    captured = capsys.readouterr()
    assert "have no effect without --sample" in captured.err
    assert "=== TEMPLATE SAMPLES ===" not in captured.out


def test_min_count_filters_out_low_count_templates(tmp_path: Path, capsys) -> None:
    assert (
        _run(tmp_path, "--sample", "--min-count", "2", "--output", str(tmp_path / "s.json"))
        == smoke.EXIT_OK
    )
    out = capsys.readouterr().out
    counts = _sample_counts(out)
    assert all(count >= 2 for count in counts)
    assert counts == [3, 2, 2, 2]


def test_min_count_above_all_counts_prints_message(tmp_path: Path, capsys) -> None:
    assert (
        _run(tmp_path, "--sample", "--min-count", "100", "--output", str(tmp_path / "s.json"))
        == smoke.EXIT_OK
    )
    out = capsys.readouterr().out
    assert "No templates matched --min-count 100." in out
    assert "=== TEMPLATE SAMPLES ===" not in out


def test_min_count_zero_exits_two(tmp_path: Path) -> None:
    code = cast(
        int,
        smoke.main(
            [
                "--deterministic",
                "--config",
                str(CONFIG_PATH),
                "--output",
                str(tmp_path / "s.json"),
                "--min-count",
                "0",
            ]
        ),
    )
    assert code == smoke.EXIT_CONFIG_ERROR


def test_min_count_without_sample_warns_and_is_ignored(tmp_path: Path, capsys) -> None:
    assert _run(tmp_path, "--min-count", "2") == smoke.EXIT_OK
    captured = capsys.readouterr()
    assert "have no effect without --sample" in captured.err
    assert "=== TEMPLATE SAMPLES ===" not in captured.out


CLUSTER_KEYS = {
    "cluster_id",
    "signature",
    "template",
    "category",
    "severity",
    "outcome",
    "service",
    "count",
    "first_seen",
    "last_seen",
    "distinct_principals",
    "distinct_ips",
    "distinct_request_ids",
    "sample_events",
    "field_summary",
    "noise_score",
    "recommended_action",
    "reasons",
    "tags",
}


def test_clusters_output_writes_valid_json_array(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    assert _run(tmp_path, "--clusters-output", str(clusters_path)) == smoke.EXIT_OK
    clusters = cast(list[dict[str, Any]], json.loads(clusters_path.read_text(encoding="utf-8")))
    assert isinstance(clusters, list)
    assert len(clusters) >= 1


def test_clusters_have_all_expected_fields(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    _run(tmp_path, "--clusters-output", str(clusters_path))
    clusters = cast(list[dict[str, Any]], json.loads(clusters_path.read_text(encoding="utf-8")))
    for cluster in clusters:
        assert set(cluster) == CLUSTER_KEYS
        assert cluster["count"] >= 1
        assert isinstance(cluster["sample_events"], list)
        assert isinstance(cluster["field_summary"], dict)


def test_clusters_are_scored(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    _run(tmp_path, "--clusters-output", str(clusters_path))
    clusters = cast(list[dict[str, Any]], json.loads(clusters_path.read_text(encoding="utf-8")))
    for cluster in clusters:
        assert cluster["recommended_action"] in ("suppress", "review", "alert")
        assert 0.0 <= cluster["noise_score"] <= 1.0
        assert isinstance(cluster["reasons"], list) and cluster["reasons"]
        assert isinstance(cluster["tags"], list) and cluster["tags"]
    # The synthetic smoke set is small (health checks are below the
    # high-count threshold), so clusters are scored non-neutrally via the
    # threshold path (noise_score ~0.5) rather than neutral 0.0/review.
    assert any(0.0 < cluster["noise_score"] <= 1.0 for cluster in clusters)


def test_summary_reports_scored_clusters(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    _run(tmp_path, "--clusters-output", str(clusters_path))
    assert _summary(tmp_path)["summary"]["scored_clusters"] is True
    # Without the flag the key is absent.
    _run(tmp_path)
    assert "scored_clusters" not in _summary(tmp_path)["summary"]


def test_cluster_count_added_to_summary(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    _run(tmp_path, "--clusters-output", str(clusters_path))
    clusters = cast(list[dict[str, Any]], json.loads(clusters_path.read_text(encoding="utf-8")))
    assert _summary(tmp_path)["summary"]["cluster_count"] == len(clusters)


def test_clusters_output_added_to_summary(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    _run(tmp_path, "--clusters-output", str(clusters_path))
    assert _summary(tmp_path)["clusters_output"] == str(clusters_path)
    # Without the flag the key is present and null.
    _run(tmp_path)
    assert _summary(tmp_path)["clusters_output"] is None


def test_without_clusters_output_no_grouping_happens(tmp_path: Path) -> None:
    _run(tmp_path)
    assert "cluster_count" not in _summary(tmp_path)["summary"]


def test_clusters_output_works_with_limit(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    _run(tmp_path, "--limit", "3", "--clusters-output", str(clusters_path))
    clusters = cast(list[dict[str, Any]], json.loads(clusters_path.read_text(encoding="utf-8")))
    total = sum(c["count"] for c in clusters)
    assert total == 3


METRICS_KEYS = {
    "total_events",
    "parsed_events",
    "malformed_events",
    "cluster_count",
    "suppressed_events",
    "review_events",
    "alert_events",
    "reduction_rate",
}


def _last_json_block(out: str) -> dict[str, Any]:
    """Extract the last complete JSON object printed to stdout."""
    lines = out.splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("{"))
    end = next(i for i in range(len(lines) - 1, -1, -1) if lines[i] == "}")
    return cast(dict[str, Any], json.loads("\n".join(lines[start : end + 1])))


def test_metrics_prints_valid_json_to_stdout(tmp_path: Path, capsys) -> None:
    assert _run(tmp_path, "--metrics", "--output", str(tmp_path / "summary.json")) == smoke.EXIT_OK
    out = capsys.readouterr().out
    metrics = _last_json_block(out)
    assert set(metrics) == METRICS_KEYS
    assert metrics["cluster_count"] >= 1


def test_metrics_with_output_writes_summary_file(tmp_path: Path, capsys) -> None:
    summary_path = tmp_path / "summary.json"
    assert _run(tmp_path, "--metrics", "--output", str(summary_path)) == smoke.EXIT_OK
    assert summary_path.is_file()
    capsys.readouterr()


def test_metrics_only_uses_default_output_path(tmp_path: Path, capsys) -> None:
    # --metrics without --output still writes the default summary file;
    # metrics additionally go to stdout.
    code = cast(
        int,
        smoke.main(["--deterministic", "--config", str(CONFIG_PATH), "--metrics"]),
    )
    assert code == smoke.EXIT_OK
    assert (PROJECT_ROOT / "out" / "smoke_template_summary.json").is_file()
    assert "cluster_count" in capsys.readouterr().out


def test_report_writes_markdown_file(tmp_path: Path) -> None:
    report_path = tmp_path / "nested" / "report.md"
    assert (
        _run(tmp_path, "--report", str(report_path), "--output", str(tmp_path / "summary.json"))
        == smoke.EXIT_OK
    )
    text = report_path.read_text(encoding="utf-8")
    assert "# Log Noise Reduction Report" in text
    assert "Top Clusters by Count" in text


def test_report_creates_parent_directories(tmp_path: Path) -> None:
    report_path = tmp_path / "deep" / "dir" / "report.md"
    _run(tmp_path, "--report", str(report_path), "--output", str(tmp_path / "summary.json"))
    assert report_path.is_file()


def test_report_added_to_summary(tmp_path: Path) -> None:
    report_path = tmp_path / "report.md"
    _run(tmp_path, "--report", str(report_path), "--output", str(tmp_path / "summary.json"))
    assert _summary(tmp_path)["report_output"] == str(report_path)
    assert _summary(tmp_path)["summary"]["cluster_count"] >= 1
    # Without the flag the key is present and null.
    _run(tmp_path)
    assert _summary(tmp_path)["report_output"] is None


def test_multiple_flags_work_together(tmp_path: Path, capsys) -> None:
    clusters_path = tmp_path / "clusters.json"
    report_path = tmp_path / "report.md"
    assert (
        _run(
            tmp_path,
            "--metrics",
            "--report",
            str(report_path),
            "--clusters-output",
            str(clusters_path),
            "--output",
            str(tmp_path / "summary.json"),
        )
        == smoke.EXIT_OK
    )
    out = capsys.readouterr().out
    assert "cluster_count" in out
    assert report_path.is_file()
    assert clusters_path.is_file()
    summary = _summary(tmp_path)
    assert summary["summary"]["cluster_count"] >= 1
    assert summary["report_output"] == str(report_path)


def test_no_grouping_without_full_pipeline_flags(tmp_path: Path) -> None:
    _run(tmp_path)
    summary = _summary(tmp_path)
    assert "cluster_count" not in summary["summary"]
    assert "scored_clusters" not in summary["summary"]


def test_min_count_with_top_sorts_filtered_templates(tmp_path: Path, capsys) -> None:
    assert (
        _run(
            tmp_path,
            "--sample",
            "--top",
            "--min-count",
            "2",
            "--output",
            str(tmp_path / "s.json"),
        )
        == smoke.EXIT_OK
    )
    out = capsys.readouterr().out
    counts = _sample_counts(out)
    assert counts == sorted(counts, reverse=True)
    assert counts == [3, 2, 2, 2]
    blocks = _sample_blocks(out)
    assert blocks[0].startswith("[1] auth.success")
