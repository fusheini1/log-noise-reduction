"""End-to-end tests running the production CLI against the official sample data.

The CLI is invoked through ``log_noise_reduction.cli.main`` for speed (plus
one subprocess test for the ``log_parser.py`` compatibility wrapper), with
outputs written to pytest ``tmp_path`` so the repo stays clean.

Note on malformed lines: ``sample_auth.log`` is plain text (auto mode never
marks text lines malformed), so the malformed-line assertions run against
``data/sample_auth.jsonl``, which contains one broken JSON line.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

from log_noise_reduction import cli

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SAMPLE_LOG = PROJECT_ROOT / "sample_auth.log"
SAMPLE_JSONL = PROJECT_ROOT / "data" / "sample_auth.jsonl"

REQUIRED_SUMMARY_KEYS = {
    "pipeline_version",
    "generated_at",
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
}


def _run_log(tmp_path: Path, output_name: str = "grouped_events.json") -> dict[str, Any]:
    """Run the CLI on sample_auth.log; return the parsed output JSON."""
    output = tmp_path / output_name
    code = cli.main(
        [
            "--input",
            str(SAMPLE_LOG),
            "--output",
            str(output),
            "--deterministic",
            "--log-level",
            "WARNING",
        ]
    )
    assert code == 0, f"CLI exited with code {code}"
    return cast(dict[str, Any], json.loads(output.read_text(encoding="utf-8")))


def test_cli_runs_on_sample_auth_log(tmp_path: Path) -> None:
    assert (
        cli.main(
            [
                "--input",
                str(SAMPLE_LOG),
                "--output",
                str(tmp_path / "grouped_events.json"),
                "--deterministic",
                "--log-level",
                "WARNING",
            ]
        )
        == 0
    )


def test_grouped_events_file_is_created(tmp_path: Path) -> None:
    output = tmp_path / "grouped_events.json"
    cli.main(
        [
            "--input",
            str(SAMPLE_LOG),
            "--output",
            str(output),
            "--deterministic",
            "--log-level",
            "WARNING",
        ]
    )
    assert output.is_file()


def test_output_is_valid_json(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    assert set(data) == {"pipeline_version", "generated_at", "summary", "clusters"}


def test_summary_fields_exist(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    assert set(data["summary"]) >= REQUIRED_SUMMARY_KEYS


def test_at_least_one_cluster_exists(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    assert data["summary"]["cluster_count"] >= 1
    assert len(data["clusters"]) >= 1


def test_malformed_line_count_is_positive(tmp_path: Path) -> None:
    # sample_auth.jsonl includes one broken JSON line -> malformed > 0.
    output = tmp_path / "out.json"
    code = cli.main(
        [
            "--input",
            str(SAMPLE_JSONL),
            "--output",
            str(output),
            "--deterministic",
            "--log-level",
            "WARNING",
        ]
    )
    assert code == 0
    data = cast(dict[str, Any], json.loads(output.read_text(encoding="utf-8")))
    assert data["summary"]["malformed_events"] > 0


def test_suspicious_cluster_is_not_suppressed(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    # Password spray: 8 failures from one IP across 6 distinct users -> alert.
    # (The [sshd] line is also auth.failure, so pick the multi-principal spray.)
    spray = next(c for c in data["clusters"] if c["category"] == "auth.failure" and c["count"] > 1)
    assert spray["recommended_action"] == "alert"
    assert spray["distinct_principals"] >= 5
    # Rare admin login is also never suppressed.
    admin = next(c for c in data["clusters"] if c["category"] == "auth.admin")
    assert admin["recommended_action"] != "suppress"


def test_benign_cluster_is_suppressed(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    # 12 health checks exceed high_count_threshold (10) -> known_health_check.
    # (The nginx health line is a separate single-event cluster.)
    health = next(
        c for c in data["clusters"] if c["category"] == "system.health" and c["count"] >= 12
    )
    assert health["recommended_action"] == "suppress"
    assert health["count"] >= 12


def test_service_tagged_events_group_into_service_clusters(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    clusters_by_service = {c["service"]: c for c in data["clusters"]}
    # Each syslog-style tag becomes its own service-specific cluster.
    assert clusters_by_service["sshd"]["category"] == "auth.failure"
    assert clusters_by_service["nginx"]["category"] == "system.health"
    assert clusters_by_service["vault"]["category"] == "auth.token"
    assert clusters_by_service["vault"]["severity"] == "critical"
    # Different services -> different signatures -> distinct clusters.
    tagged = [c for c in data["clusters"] if c["service"] in ("sshd", "nginx", "vault")]
    assert len(tagged) == 3
    assert len({c["signature"] for c in tagged}) == 3


def test_deterministic_output_stable_across_runs(tmp_path: Path) -> None:
    _run_log(tmp_path, output_name="run1.json")
    _run_log(tmp_path, output_name="run2.json")
    assert (tmp_path / "run1.json").read_bytes() == (tmp_path / "run2.json").read_bytes()


def test_log_parser_wrapper_works(tmp_path: Path) -> None:
    output = tmp_path / "wrapper.json"
    result = subprocess.run(
        [
            sys.executable,
            "log_parser.py",
            "--input",
            str(SAMPLE_LOG),
            "--output",
            str(output),
            "--deterministic",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["summary"]["cluster_count"] >= 1


def test_reduction_rate_in_range(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    assert 0.0 <= data["summary"]["reduction_rate"] <= 1.0


def test_clusters_sorted_by_count_descending(tmp_path: Path) -> None:
    data = _run_log(tmp_path)
    counts = [cluster["count"] for cluster in data["clusters"]]
    assert counts == sorted(counts, reverse=True)
