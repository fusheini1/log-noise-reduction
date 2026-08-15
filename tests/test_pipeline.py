"""Tests for the pipeline orchestration (``log_noise_reduction.pipeline``).

Exercises ``run_pipeline()`` directly with constructed ``argparse.Namespace``
objects, covering text/JSONL input, malformed handling, min-cluster-size,
template-mode override, and deterministic output.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, cast

from log_noise_reduction import pipeline
from log_noise_reduction.config import DEFAULT_CONFIG

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"


def _args(**overrides: object) -> argparse.Namespace:
    """Build a Namespace with the same defaults the CLI parser would produce."""
    defaults: dict[str, object] = {
        "input": ["-"],
        "output": "out.json",
        "config": str(DEFAULT_CONFIG_PATH),
        "format": "auto",
        "report": None,
        "metrics": None,
        "malformed_output": None,
        "min_cluster_size": 1,
        "time_window": 300,
        "template_mode": None,
        "deterministic": True,
    }
    defaults.update(overrides)
    return argparse.Namespace(**defaults)


def _write_jsonl(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _login_line(i: int = 1) -> str:
    return json.dumps(
        {
            "timestamp": f"2026-01-15T09:00:0{i}Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.auth.login",
            "outcome": "success",
            "protoPayload": {
                "authenticationInfo": {"principalEmail": f"user{i}@example.com"},
                "requestMetadata": {"callerIp": f"203.0.113.{10 + i}"},
                "requestId": f"3b2f7f06-{i:04x}-4000-8000-00000000000{i}",
            },
        }
    )


def _output(tmp_path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((tmp_path / "out.json").read_text(encoding="utf-8")))


def test_full_pipeline_text_input(tmp_path: Path) -> None:
    text = tmp_path / "sample.log"
    text.write_text(
        "2026-01-15T09:00:01Z INFO google.auth.login user=alice@example.com "
        "outcome=success\n"
        "2026-01-15T09:00:02Z ERROR google.auth.login user=bob@example.com "
        "reason=invalid_password\n",
        encoding="utf-8",
    )
    args = _args(input=[str(text)], output=str(tmp_path / "out.json"))
    assert pipeline.run_pipeline(args) == pipeline.EXIT_OK
    output = _output(tmp_path)
    assert output["summary"]["parsed_events"] == 2
    assert output["summary"]["cluster_count"] >= 1


def test_full_pipeline_jsonl_input(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_login_line(1), _login_line(2)])
    args = _args(input=[str(tmp_path / "in.jsonl")], output=str(tmp_path / "out.json"))
    assert pipeline.run_pipeline(args) == pipeline.EXIT_OK
    output = _output(tmp_path)
    assert output["summary"]["total_lines"] == 2
    assert output["summary"]["parsed_events"] == 2
    # Two successful logins collapse into a single cluster.
    assert output["summary"]["cluster_count"] == 1
    assert output["clusters"][0]["count"] == 2


def test_malformed_lines_handled_gracefully(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_login_line(1), "{broken json"])
    args = _args(input=[str(tmp_path / "in.jsonl")], output=str(tmp_path / "out.json"))
    assert pipeline.run_pipeline(args) == pipeline.EXIT_OK
    output = _output(tmp_path)
    assert output["summary"]["parsed_events"] == 1
    assert output["summary"]["malformed_events"] == 1
    assert output["summary"]["total_lines"] == 2


def test_min_cluster_size_marks_rare(tmp_path: Path) -> None:
    # Two identical events (cluster count 2) + one different event (count 1).
    lines = [
        _login_line(1),
        _login_line(2),
        json.dumps(
            {
                "timestamp": "2026-01-15T09:10:00Z",
                "severity": "WARNING",
                "service": "worker",
                "message": "queue backlog exceeded threshold",
            }
        ),
    ]
    _write_jsonl(tmp_path / "in.jsonl", lines)

    args = _args(
        input=[str(tmp_path / "in.jsonl")],
        output=str(tmp_path / "out.json"),
        min_cluster_size=2,
    )
    assert pipeline.run_pipeline(args) == pipeline.EXIT_OK
    clusters = _output(tmp_path)["clusters"]
    by_count = {cluster["count"]: cluster for cluster in clusters}
    assert "rare" in by_count[1]["tags"]  # below threshold: marked rare
    assert "rare" not in by_count[2]["tags"]  # at threshold: not rare


def test_template_mode_override(tmp_path: Path) -> None:
    line = json.dumps(
        {
            "timestamp": "2026-01-15T09:10:00Z",
            "severity": "WARNING",
            "service": "worker",
            "message": "queue backlog exceeded threshold",
        }
    )
    _write_jsonl(tmp_path / "in.jsonl", [line])

    # Strict mode: no explicit definition matches -> stable "unknown" template.
    strict_args = _args(
        input=[str(tmp_path / "in.jsonl")],
        output=str(tmp_path / "strict.json"),
        template_mode="strict",
    )
    assert pipeline.run_pipeline(strict_args) == pipeline.EXIT_OK
    strict_cluster = json.loads((tmp_path / "strict.json").read_text(encoding="utf-8"))["clusters"][
        0
    ]
    assert strict_cluster["template"] == "unknown"

    # Hybrid mode: adaptive fallback produces a real template.
    hybrid_args = _args(
        input=[str(tmp_path / "in.jsonl")],
        output=str(tmp_path / "hybrid.json"),
        template_mode="hybrid",
    )
    assert pipeline.run_pipeline(hybrid_args) == pipeline.EXIT_OK
    hybrid_cluster = json.loads((tmp_path / "hybrid.json").read_text(encoding="utf-8"))["clusters"][
        0
    ]
    assert hybrid_cluster["template"] != "unknown"


def test_deterministic_flag(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_login_line(1), _login_line(2)])
    args = _args(
        input=[str(tmp_path / "in.jsonl")],
        output=str(tmp_path / "out.json"),
        deterministic=True,
    )
    assert pipeline.run_pipeline(args) == pipeline.EXIT_OK
    assert _output(tmp_path)["generated_at"] == "1970-01-01T00:00:00Z"

    # Non-deterministic runs use a real timestamp (not the pinned value).
    args.deterministic = False
    assert pipeline.run_pipeline(args) == pipeline.EXIT_OK
    assert _output(tmp_path)["generated_at"] != "1970-01-01T00:00:00Z"


def test_invalid_config_exits_2(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_login_line(1)])
    bad = tmp_path / "bad.json"
    bad.write_text('{"templates": {"mode": "bogus"}}', encoding="utf-8")
    args = _args(
        input=[str(tmp_path / "in.jsonl")],
        output=str(tmp_path / "out.json"),
        config=str(bad),
    )
    assert pipeline.run_pipeline(args) == pipeline.EXIT_CONFIG_ERROR
    assert DEFAULT_CONFIG["templates"]["mode"] == "hybrid"  # sanity: defaults intact
