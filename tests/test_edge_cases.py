"""Edge-case hardening tests for the production CLI.

Exercises unusual inputs and configurations through ``cli.main()`` to prove
the pipeline degrades gracefully instead of crashing: empty/malformed inputs,
very long and Unicode lines, null bytes, high-cardinality data, extreme
timestamps and config values, and concurrent runs.
"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, cast

from log_noise_reduction import cli

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"


def _login_line(i: int = 1, user: str = "alice@example.com") -> str:
    return json.dumps(
        {
            "timestamp": f"2026-01-15T09:00:0{i % 60}Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.auth.login",
            "outcome": "success",
            "protoPayload": {
                "authenticationInfo": {"principalEmail": user},
                "requestMetadata": {"callerIp": f"203.0.113.{10 + (i % 245)}"},
                "requestId": f"3b2f7f06-{i:04x}-4000-8000-00000000000{i % 10}",
            },
        }
    )


def _write(path: Path, lines: list[str]) -> Path:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def _output(tmp_path: Path, name: str = "out.json") -> dict[str, Any]:
    return cast(dict[str, Any], json.loads((tmp_path / name).read_text(encoding="utf-8")))


def _run(tmp_path: Path, name: str, *extra: str, lines: list[str]) -> int:
    _write(tmp_path / "in.jsonl", lines)
    return cli.main(
        ["--input", str(tmp_path / "in.jsonl"), "--output", str(tmp_path / name), *extra]
    )


def test_empty_input_produces_zero_clusters(tmp_path: Path, capsys) -> None:
    code = _run(tmp_path, "out.json", lines=[])
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["total_lines"] == 0
    assert out["summary"]["parsed_events"] == 0
    assert out["summary"]["cluster_count"] == 0
    assert out["clusters"] == []


def test_only_malformed_lines_produces_valid_output(tmp_path: Path, capsys) -> None:
    lines = ["{not json", "garbage line without structure", "2026-01-01T00:00:00Z INFO broken"]
    code = _run(tmp_path, "out.json", lines=lines)
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["total_lines"] == 3
    assert out["summary"]["parsed_events"] + out["summary"]["malformed_events"] == 3
    assert out["summary"]["malformed_events"] >= 1
    assert isinstance(out["clusters"], list)


def test_very_long_lines_are_handled(tmp_path: Path, capsys) -> None:
    long_value = "x" * 12_000
    lines = [
        json.dumps(
            {
                "timestamp": "2026-01-15T09:00:01Z",
                "severity": "INFO",
                "service": "svc",
                "message": long_value,
            }
        )
    ]
    code = _run(tmp_path, "out.json", lines=lines)
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["total_lines"] == 1
    assert out["summary"]["parsed_events"] == 1


def test_unicode_content_is_handled(tmp_path: Path, capsys) -> None:
    lines = [
        json.dumps(
            {
                "timestamp": "2026-01-15T09:00:01Z",
                "severity": "WARNING",
                "service": "svc",
                "event_type": "login",
                "outcome": "failure",
                "reason": "héllo wörld ünïcode 日本語 🚀",
            }
        )
    ]
    code = _run(tmp_path, "out.json", lines=lines)
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["parsed_events"] == 1


def test_null_bytes_are_handled_gracefully(tmp_path: Path, capsys) -> None:
    # A JSON line containing a raw null byte is invalid JSON; it must become a
    # malformed line, not a crash.
    bad = '{"timestamp": "2026-01-15T09:00:01Z", "message": "a\x00b"}'
    code = _run(tmp_path, "out.json", lines=[bad])
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["malformed_events"] == 1
    assert out["summary"]["parsed_events"] == 0


def test_high_cardinality_groups_correctly(tmp_path: Path, capsys) -> None:
    # 1000 logins with distinct users and IPs must collapse onto templates
    # instead of exploding into 1000 clusters.
    lines = [_login_line(i, user=f"user{i}@example.com") for i in range(1000)]
    code = _run(tmp_path, "out.json", lines=lines)
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["total_lines"] == 1000
    assert out["summary"]["parsed_events"] == 1000
    assert sum(c["count"] for c in out["clusters"]) == 1000
    assert len(out["clusters"]) < 50, "templates must collapse high-cardinality data"


def test_identical_timestamps_are_handled(tmp_path: Path, capsys) -> None:
    lines = [_login_line(1) for _ in range(5)]
    code = _run(tmp_path, "out.json", lines=lines)
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["parsed_events"] == 5
    cluster = out["clusters"][0]
    assert cluster["count"] == 5
    assert cluster["first_seen"] == cluster["last_seen"]


def test_future_timestamps_are_handled(tmp_path: Path, capsys) -> None:
    lines = [
        json.dumps(
            {
                "timestamp": "2099-12-31T23:59:59Z",
                "severity": "INFO",
                "service": "svc",
                "event_type": "login",
                "outcome": "success",
                "principalEmail": "future@example.com",
            }
        )
    ]
    code = _run(tmp_path, "out.json", lines=lines)
    assert code == 0
    out = _output(tmp_path)
    assert out["summary"]["parsed_events"] == 1
    assert out["clusters"][0]["first_seen"].startswith("2099-")


def test_extreme_config_values_are_handled(tmp_path: Path, capsys) -> None:
    # --min-cluster-size 0 and huge values are accepted without crashing.
    lines = [_login_line(i) for i in range(3)]
    code = _run(tmp_path, "zero.json", "--min-cluster-size", "0", lines=lines)
    assert code == 0
    assert _output(tmp_path, "zero.json")["clusters"][0]["count"] == 3

    code = _run(tmp_path, "huge.json", "--min-cluster-size", "1000000", lines=lines)
    assert code == 0
    assert "rare" in _output(tmp_path, "huge.json")["clusters"][0]["tags"]

    # A scoring threshold outside [0, 1] is a clean configuration error.
    bad_config = tmp_path / "bad.json"
    bad_config.write_text('{"scoring": {"suppress_threshold": 5.0}}', encoding="utf-8")
    _write(tmp_path / "in.jsonl", lines)
    code = cli.main(
        [
            "--input",
            str(tmp_path / "in.jsonl"),
            "--output",
            str(tmp_path / "bad_out.json"),
            "--config",
            str(bad_config),
        ]
    )
    assert code == 2
    assert "configuration error" in capsys.readouterr().err


def test_concurrent_runs_do_not_interfere(tmp_path: Path, capsys) -> None:
    def run(name: str, user: str) -> int:
        lines = [_login_line(i, user=user) for i in range(20)]
        _write(tmp_path / f"in_{name}.jsonl", lines)
        return cli.main(
            [
                "--input",
                str(tmp_path / f"in_{name}.jsonl"),
                "--output",
                str(tmp_path / f"out_{name}.json"),
            ]
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        codes = list(
            pool.map(lambda n: run(*n), [("a", "alice@example.com"), ("b", "bob@example.com")])
        )
    assert codes == [0, 0]
    for name in ("a", "b"):
        out = _output(tmp_path, f"out_{name}.json")
        assert out["summary"]["total_lines"] == 20
        assert out["summary"]["parsed_events"] == 20
        assert sum(c["count"] for c in out["clusters"]) == 20
