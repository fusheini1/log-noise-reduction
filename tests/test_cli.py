"""Tests for the production CLI (``log_noise_reduction.cli``).

Exercises ``main()`` directly (fast, no subprocess) plus one subprocess test
for the ``log_parser.py`` compatibility wrapper.
"""

from __future__ import annotations

import gzip
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import pytest

from log_noise_reduction import cli

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"


def _line(i: int = 1, user: str = "alice@example.com") -> str:
    return json.dumps(
        {
            "timestamp": f"2026-01-15T09:00:0{i}Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.auth.login",
            "outcome": "success",
            "protoPayload": {
                "authenticationInfo": {"principalEmail": user},
                "requestMetadata": {"callerIp": f"203.0.113.{10 + i}"},
                "requestId": f"3b2f7f06-{i:04x}-4000-8000-00000000000{i}",
            },
        }
    )


def _write_jsonl(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _output(tmp_path: Path) -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((tmp_path / "out.json").read_text(encoding="utf-8")))


def test_missing_input_file_exits_1(tmp_path: Path, capsys) -> None:
    code = cli.main(
        ["--input", str(tmp_path / "missing.log"), "--output", str(tmp_path / "out.json")]
    )
    assert code == 1


def test_missing_output_is_argparse_error(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_line()])
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--input", str(tmp_path / "in.jsonl")])
    assert excinfo.value.code == 2


def test_invalid_config_exits_2(tmp_path: Path, capsys) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_line()])
    bad_config = tmp_path / "bad.json"
    bad_config.write_text('{"templates": {"mode": "nope"}}', encoding="utf-8")
    code = cli.main(
        [
            "--input",
            str(tmp_path / "in.jsonl"),
            "--output",
            str(tmp_path / "out.json"),
            "--config",
            str(bad_config),
        ]
    )
    assert code == 2
    assert "configuration error" in capsys.readouterr().err


def test_processes_text_fixture_exit_0(tmp_path: Path) -> None:
    text = tmp_path / "sample.log"
    text.write_text(
        "2026-01-15T09:00:01Z INFO google.auth.login user=alice@example.com outcome=success\n"
        "2026-01-15T09:00:02Z INFO google.auth.login user=bob@example.com outcome=success\n",
        encoding="utf-8",
    )
    code = cli.main(
        ["--input", str(text), "--output", str(tmp_path / "out.json"), "--deterministic"]
    )
    assert code == 0
    output = _output(tmp_path)
    assert output["summary"]["parsed_events"] == 2


def test_produces_valid_json_output(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_line(1), _line(2)])
    assert (
        cli.main(["--input", str(tmp_path / "in.jsonl"), "--output", str(tmp_path / "out.json")])
        == 0
    )
    output = _output(tmp_path)
    assert set(output) == {"pipeline_version", "generated_at", "summary", "clusters"}
    assert {"total_lines", "parsed_events", "cluster_count", "reduction_rate"} <= set(
        output["summary"]
    )
    assert isinstance(output["clusters"], list)


def test_deterministic_mode_pins_generated_at(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_line(1), _line(2)])
    cli.main(
        [
            "--input",
            str(tmp_path / "in.jsonl"),
            "--output",
            str(tmp_path / "out.json"),
            "--deterministic",
        ]
    )
    assert _output(tmp_path)["generated_at"] == "1970-01-01T00:00:00Z"


def test_writes_malformed_lines(tmp_path: Path) -> None:
    malformed_path = tmp_path / "malformed.jsonl"
    _write_jsonl(tmp_path / "in.jsonl", [_line(1), "{broken json"])
    code = cli.main(
        [
            "--input",
            str(tmp_path / "in.jsonl"),
            "--output",
            str(tmp_path / "out.json"),
            "--malformed-output",
            str(malformed_path),
        ]
    )
    assert code == 0
    records = [json.loads(line) for line in malformed_path.read_text(encoding="utf-8").splitlines()]
    assert len(records) == 1
    assert records[0]["raw"] == "{broken json"
    assert records[0]["errors"]


def test_writes_metrics(tmp_path: Path) -> None:
    metrics_path = tmp_path / "metrics.json"
    _write_jsonl(tmp_path / "in.jsonl", [_line(1), _line(2)])
    code = cli.main(
        [
            "--input",
            str(tmp_path / "in.jsonl"),
            "--output",
            str(tmp_path / "out.json"),
            "--metrics",
            str(metrics_path),
        ]
    )
    assert code == 0
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    assert {"total_events", "cluster_count", "suppressed_events", "reduction_rate"} <= set(metrics)
    assert metrics["total_events"] == 2


def test_writes_markdown_report(tmp_path: Path) -> None:
    report_path = tmp_path / "report.md"
    _write_jsonl(tmp_path / "in.jsonl", [_line(1), _line(2)])
    code = cli.main(
        [
            "--input",
            str(tmp_path / "in.jsonl"),
            "--output",
            str(tmp_path / "out.json"),
            "--report",
            str(report_path),
        ]
    )
    assert code == 0
    assert report_path.is_file()
    content = report_path.read_text(encoding="utf-8")
    assert content.startswith("# Log Noise Reduction Report")
    assert "| Total lines | 2 |" in content


def test_version_prints_and_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--version"])
    assert excinfo.value.code == 0
    assert "1.0.0" in capsys.readouterr().out


def test_help_prints_and_exits_zero(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        cli.main(["--help"])
    assert excinfo.value.code == 0
    assert "usage:" in capsys.readouterr().out


def test_multiple_input_files(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "a.jsonl", [_line(1), _line(2)])
    _write_jsonl(tmp_path / "b.jsonl", [_line(3), _line(4)])
    code = cli.main(
        [
            "--input",
            str(tmp_path / "a.jsonl"),
            "--input",
            str(tmp_path / "b.jsonl"),
            "--output",
            str(tmp_path / "out.json"),
        ]
    )
    assert code == 0
    assert _output(tmp_path)["summary"]["total_lines"] == 4


def test_stdin_input(tmp_path: Path, monkeypatch) -> None:
    data = _line(1) + "\n" + _line(2) + "\n"
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data.encode("utf-8"))))
    code = cli.main(["--input", "-", "--output", str(tmp_path / "out.json")])
    assert code == 0
    assert _output(tmp_path)["summary"]["parsed_events"] == 2


def test_gzip_input(tmp_path: Path) -> None:
    gz_path = tmp_path / "in.jsonl.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
        fh.write(_line(1) + "\n" + _line(2) + "\n")
    code = cli.main(["--input", str(gz_path), "--output", str(tmp_path / "out.json")])
    assert code == 0
    assert _output(tmp_path)["summary"]["total_lines"] == 2


def test_jsonl_input(tmp_path: Path) -> None:
    _write_jsonl(tmp_path / "in.jsonl", [_line(1), _line(2)])
    code = cli.main(["--input", str(tmp_path / "in.jsonl"), "--output", str(tmp_path / "out.json")])
    assert code == 0
    output = _output(tmp_path)
    assert output["summary"]["parsed_events"] == 2
    assert output["summary"]["malformed_events"] == 0


def test_log_parser_wrapper_help(tmp_path: Path) -> None:
    result = subprocess.run(
        [sys.executable, "log_parser.py", "--help"],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    assert "usage:" in result.stdout
