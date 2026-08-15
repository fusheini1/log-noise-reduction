"""Tests for the performance scaling script (``scripts/benchmark_performance.py``).

The script measures reader -> normalizer -> template_engine throughput across
dataset sizes and prints a Markdown table. Tests use the
``PERF_BENCHMARK_SIZES`` env var to keep runs fast.
"""

import importlib.util
import json
import os
from pathlib import Path
from typing import Any, cast

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "benchmark_performance.py"

_spec = importlib.util.spec_from_file_location("benchmark_performance", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
perf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(perf)


def test_script_runs_and_exits_zero(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "100,200")
    code = perf.main([])
    out = capsys.readouterr().out
    assert code == perf.EXIT_OK
    assert out.strip()


def test_output_contains_table_headers_and_sizes(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "100,200")
    perf.main([])
    out = capsys.readouterr().out
    assert "Events" in out
    assert "Time (s)" in out
    assert "Events/sec" in out
    assert "Templates" in out
    assert "100" in out
    assert "200" in out


def test_rows_are_well_formed(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "100,200")
    perf.main([])
    out = capsys.readouterr().out
    rows = [line for line in out.splitlines() if line.startswith("|")]
    # Header, separator, then one row per size.
    assert len(rows) == 4
    for row in rows[2:]:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert len(cells) == 5
        events, time_s, eps, templates, peak_mb = cells
        assert int(events.replace(",", "")) > 0
        assert float(time_s) > 0
        assert int(eps.replace(",", "")) > 0
        assert int(templates) >= 1
        assert int(peak_mb) >= 0


def test_clusters_flag_adds_column_and_counts(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "100,200")
    assert perf.main(["--clusters"]) == perf.EXIT_OK
    out = capsys.readouterr().out
    assert "Clusters" in out
    rows = [line for line in out.splitlines() if line.startswith("|")]
    for row in rows[2:]:
        cells = [cell.strip() for cell in row.strip("|").split("|")]
        assert len(cells) == 6
        events, time_s, eps, templates, clusters, peak_mb = cells
        assert int(events.replace(",", "")) > 0
        assert float(time_s) > 0
        assert int(eps.replace(",", "")) > 0
        assert int(templates) >= 1
        assert int(clusters) >= 1
        assert int(peak_mb) >= 0


def test_clusters_column_absent_without_flag(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "100")
    perf.main([])
    out = capsys.readouterr().out
    assert "Clusters" not in out
    rows = [line for line in out.splitlines() if line.startswith("|")]
    assert len(rows[2].strip("|").split("|")) == 5


def test_cli_sizes_override_env(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "100")
    code = perf.main(["150"])
    out = capsys.readouterr().out
    assert code == perf.EXIT_OK
    assert "150" in out
    assert "100" not in out


def test_invalid_size_exits_three(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "100,bogus")
    code = perf.main([])
    err = capsys.readouterr().err
    assert code == perf.EXIT_PROCESSING_ERROR
    assert "invalid benchmark size" in err


def test_non_positive_size_exits_three(capsys, monkeypatch) -> None:
    monkeypatch.setenv(perf.SIZES_ENV, "0")
    code = perf.main([])
    err = capsys.readouterr().err
    assert code == perf.EXIT_PROCESSING_ERROR
    assert "positive" in err


def test_sizes_env_cleaned_up(monkeypatch) -> None:
    assert os.environ.get(perf.SIZES_ENV) is None


def test_synthetic_mix_reuses_smoke_benchmark_lines() -> None:
    lines = cast(list[str], perf._smoke._benchmark_lines(100))
    parsed = [json.loads(line) for line in lines]
    assert len(parsed) == 100
    outcomes: dict[str, int] = {}
    for event in cast(list[dict[str, Any]], parsed):
        outcome = event.get("outcome", "other")
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
    assert outcomes["success"] == 60
    assert outcomes["failure"] == 20
    # 10 token refreshes + 10 health checks, each with no "outcome" key.
    assert outcomes["other"] == 20
