"""Schema-lock tests for the smoke script summary JSON.

The smoke script's summary output shape is locked here (no external JSON Schema
library): run the script, load the output, and validate every key, its type,
and cross-field invariants against ``SMOKE_SUMMARY_SCHEMA``.
"""

import importlib.util
import json
import re
from pathlib import Path
from typing import Any, cast

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "smoke_template_pipeline.py"
CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"

_spec = importlib.util.spec_from_file_location("smoke_template_pipeline", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke)

ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$")

REQUIRED_TOP_LEVEL = {
    "generated_at",
    "config_file",
    "input_source",
    "template_mode",
    "summary",
    "signature_counts",
    "template_counts",
    "category_counts",
    "severity_counts",
}
REQUIRED_SUMMARY = {
    "total_events",
    "parsed_events",
    "malformed_events",
    "skipped_events",
    "unique_templates",
    "unique_signatures",
}


def _run_smoke(tmp_path: Path, *extra: str) -> int:
    return cast(
        int,
        smoke.main(
            [
                "--deterministic",
                "--config",
                str(CONFIG_PATH),
                "--output",
                str(tmp_path / "summary.json"),
                *extra,
            ]
        ),
    )


def _load_summary(tmp_path: Path) -> dict[str, Any]:
    return cast(
        dict[str, Any],
        json.loads((tmp_path / "summary.json").read_text(encoding="utf-8")),
    )


def test_run_produces_summary(tmp_path: Path) -> None:
    assert _run_smoke(tmp_path) == smoke.EXIT_OK
    assert (tmp_path / "summary.json").is_file()


def test_all_required_top_level_keys_present(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    assert set(_load_summary(tmp_path)) >= REQUIRED_TOP_LEVEL


def test_all_required_summary_keys_present(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    assert set(_load_summary(tmp_path)["summary"]) == REQUIRED_SUMMARY


def test_top_level_key_types(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    summary = _load_summary(tmp_path)
    for key in ("generated_at", "config_file", "input_source", "template_mode"):
        assert isinstance(summary[key], str)
    for key in (
        "signature_counts",
        "template_counts",
        "category_counts",
        "severity_counts",
    ):
        assert isinstance(summary[key], dict)
    assert isinstance(summary["summary"], dict)


def test_summary_key_types(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    inner = _load_summary(tmp_path)["summary"]
    for key in REQUIRED_SUMMARY:
        assert isinstance(inner[key], int)


def test_events_output_optional_and_string(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    summary = _load_summary(tmp_path)
    # Without --events-output the key is present and null (not omitted).
    assert summary["events_output"] is None

    events_path = tmp_path / "events.jsonl"
    _run_smoke(tmp_path, "--events-output", str(events_path))
    summary = _load_summary(tmp_path)
    assert summary["events_output"] == str(events_path)


def test_clusters_output_optional_and_string(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    summary = _load_summary(tmp_path)
    assert summary["clusters_output"] is None
    assert "cluster_count" not in summary["summary"]

    clusters_path = tmp_path / "clusters.json"
    _run_smoke(tmp_path, "--clusters-output", str(clusters_path))
    summary = _load_summary(tmp_path)
    assert summary["clusters_output"] == str(clusters_path)
    assert summary["summary"]["cluster_count"] >= 1


def test_cluster_count_is_non_negative_integer(tmp_path: Path) -> None:
    clusters_path = tmp_path / "clusters.json"
    _run_smoke(tmp_path, "--clusters-output", str(clusters_path))
    cluster_count = _load_summary(tmp_path)["summary"]["cluster_count"]
    assert isinstance(cluster_count, int)
    assert cluster_count >= 0


def test_generated_at_is_deterministic_iso(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    generated_at = _load_summary(tmp_path)["generated_at"]
    assert ISO_UTC_RE.match(generated_at)
    assert generated_at == "1970-01-01T00:00:00Z"


def test_counts_are_non_negative(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    inner = _load_summary(tmp_path)["summary"]
    for key in REQUIRED_SUMMARY:
        assert inner[key] >= 0


def test_counts_are_consistent(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    summary = _load_summary(tmp_path)
    inner = summary["summary"]
    assert inner["unique_templates"] == len(summary["template_counts"])
    assert inner["unique_signatures"] == len(summary["signature_counts"])
    assert inner["total_events"] == (
        inner["parsed_events"] + inner["malformed_events"] + inner["skipped_events"]
    )


def test_schema_constant_matches_output_structure(tmp_path: Path) -> None:
    _run_smoke(tmp_path)
    summary = _load_summary(tmp_path)
    for key, expected_type in smoke.SMOKE_SUMMARY_SCHEMA.items():
        if key in ("events_output", "clusters_output", "report_output"):
            continue  # nullable optional keys, checked separately
        assert key in summary
        if key == "summary":
            for sub_key, sub_type in expected_type.items():
                if sub_key == "cluster_count":
                    continue  # optional: present only with --clusters-output
                assert isinstance(summary[key][sub_key], sub_type)
        else:
            assert isinstance(summary[key], expected_type)
