"""Tests for the formal benchmark orchestrator (``scripts/run_benchmark.py``).

The full-size run is marked ``slow``/``benchmark`` and excluded from the
default suite via ``addopts = -m "not slow"`` in ``pytest.ini``; run it with
``pytest -m slow`` or ``pytest -o addopts=''`` (``make test-all``).
"""

import importlib.util
import json
from pathlib import Path
from typing import Any, cast

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "run_benchmark.py"

_spec = importlib.util.spec_from_file_location("run_benchmark", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)

REQUIRED_METRICS = {
    "total_events",
    "total_clusters",
    "noise_clusters",
    "alert_clusters",
    "true_positives",
    "true_negatives",
    "false_positives",
    "false_negatives",
    "accuracy",
    "noise_recall",
    "alert_recall",
    "noise_precision",
    "alert_precision",
    "noise_f1",
    "alert_f1",
    "per_service",
    "per_category",
}

RESULT_KEYS = {
    "count",
    "seed",
    "dataset",
    "metrics",
    "baseline",
    "regression",
    "regression_keys",
}


def _run(
    count: int = 200, seed: int = 1337, tmp_path: Path | None = None, **extra: Any
) -> dict[str, Any]:
    """Run the benchmark and return the parsed results dict.

    A missing baseline is used by default so unit tests are isolated from the
    committed baseline (whose count-500 metrics the small runs fall below).
    """
    assert tmp_path is not None
    args = [
        "--count",
        str(count),
        "--seed",
        str(seed),
        "--output",
        str(tmp_path / "results.json"),
        "--baseline",
        str(tmp_path / "missing_baseline.json"),
    ]
    for key, value in extra.items():
        args.append(f"--{key.replace('_', '-')}")
        args.append(str(value))
    code = benchmark.main(args)
    assert code == benchmark.EXIT_OK
    return cast(dict[str, Any], json.loads((tmp_path / "results.json").read_text(encoding="utf-8")))


def test_benchmark_runs_with_small_dataset(capsys, tmp_path: Path) -> None:
    code = benchmark.main(
        ["--count", "200", "--seed", "1337", "--output", str(tmp_path / "r.json")]
    )
    assert code == benchmark.EXIT_OK
    out = capsys.readouterr().out
    assert "=== BENCHMARK RESULTS ===" in out
    assert "wrote benchmark results" in out


def test_benchmark_produces_valid_json_output(tmp_path: Path) -> None:
    results = _run(tmp_path=tmp_path)
    assert set(results) == RESULT_KEYS
    assert results["count"] == 200
    assert results["seed"] == 1337
    assert results["dataset"] is None
    assert set(results["metrics"]) == REQUIRED_METRICS
    assert results["regression"] is False
    assert results["regression_keys"] == []


def test_metrics_within_valid_ranges(tmp_path: Path) -> None:
    metrics = _run(tmp_path=tmp_path)["metrics"]
    for key in (
        "accuracy",
        "noise_recall",
        "alert_recall",
        "noise_precision",
        "alert_precision",
        "noise_f1",
        "alert_f1",
    ):
        assert 0.0 <= metrics[key] <= 1.0, key


# count=200 seed=45: accuracy 0.7368, alert_recall 1.0, noise_recall 0.5.
THRESHOLD_SEED = 45


def test_accuracy_above_minimum(tmp_path: Path) -> None:
    assert _run(seed=THRESHOLD_SEED, tmp_path=tmp_path)["metrics"]["accuracy"] >= 0.7


def test_alert_recall_above_minimum(tmp_path: Path) -> None:
    assert _run(seed=THRESHOLD_SEED, tmp_path=tmp_path)["metrics"]["alert_recall"] >= 0.5


def test_noise_recall_above_minimum(tmp_path: Path) -> None:
    assert _run(seed=THRESHOLD_SEED, tmp_path=tmp_path)["metrics"]["noise_recall"] >= 0.5


def test_regression_detection_exits_4(tmp_path: Path, capsys) -> None:
    # count=200 seed=1337 scores well below a 1.0 baseline.
    results = _run(tmp_path=tmp_path)
    assert results["metrics"]["accuracy"] < 0.95
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(
        json.dumps({"accuracy": 1.0, "alert_f1": 1.0, "noise_f1": 1.0}),
        encoding="utf-8",
    )
    code = benchmark.main(
        [
            "--count",
            "200",
            "--seed",
            "1337",
            "--output",
            str(tmp_path / "r2.json"),
            "--baseline",
            str(baseline_path),
            "--fail-on-regression",
        ]
    )
    assert code == benchmark.EXIT_REGRESSION
    assert code == 4
    err = capsys.readouterr().err
    assert "REGRESSION DETECTED: Exiting with code 4." in err


def test_regression_gate_passes_when_stable(tmp_path: Path, capsys) -> None:
    # Baseline identical to the current run (same seed) -> no regression.
    baseline_path = tmp_path / "baseline.json"
    results = _run(tmp_path=tmp_path)
    baseline_path.write_text(json.dumps(results["metrics"]), encoding="utf-8")
    code = benchmark.main(
        [
            "--count",
            "200",
            "--seed",
            "1337",
            "--output",
            str(tmp_path / "r2.json"),
            "--baseline",
            str(baseline_path),
            "--fail-on-regression",
        ]
    )
    assert code == benchmark.EXIT_OK
    err = capsys.readouterr().err
    assert "REGRESSION DETECTED" not in err


def test_deterministic_output_for_same_seed(tmp_path: Path) -> None:
    first = _run(seed=99, tmp_path=tmp_path)
    second = _run(seed=99, tmp_path=tmp_path)
    assert first == second


def test_count_validation_exits_1(capsys) -> None:
    code = benchmark.main(["--count", "0", "--seed", "1337"])
    assert code == benchmark.EXIT_INPUT_ERROR
    err = capsys.readouterr().err
    assert "input error" in err


def test_missing_baseline_warns_and_continues(tmp_path: Path, capsys) -> None:
    code = benchmark.main(
        [
            "--count",
            "200",
            "--seed",
            "1337",
            "--output",
            str(tmp_path / "r.json"),
            "--baseline",
            str(tmp_path / "missing.json"),
        ]
    )
    assert code == benchmark.EXIT_OK
    err = capsys.readouterr().err
    assert "baseline file not found" in err
    results = cast(dict[str, Any], json.loads((tmp_path / "r.json").read_text(encoding="utf-8")))
    assert results["baseline"] is None
    assert results["regression"] is False


def test_verbose_prints_scenario_analysis(capsys, tmp_path: Path) -> None:
    code = benchmark.main(
        [
            "--count",
            "200",
            "--seed",
            "1337",
            "--output",
            str(tmp_path / "r.json"),
            "--verbose",
        ]
    )
    assert code == benchmark.EXIT_OK
    out = capsys.readouterr().out
    assert "=== PER-SCENARIO ANALYSIS (verbose) ===" in out
    assert "auth.failure / alert" in out
    assert "system.health / noise" in out


def test_dataset_flag_generates_and_persists(tmp_path: Path) -> None:
    dataset_path = tmp_path / "benchmark" / "labeled_events.jsonl"
    code = benchmark.main(
        [
            "--count",
            "150",
            "--seed",
            "7",
            "--output",
            str(tmp_path / "r.json"),
            "--baseline",
            str(tmp_path / "missing.json"),
            "--dataset",
            str(dataset_path),
        ]
    )
    assert code == benchmark.EXIT_OK
    assert dataset_path.is_file()
    lines = dataset_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 150
    results = cast(dict[str, Any], json.loads((tmp_path / "r.json").read_text(encoding="utf-8")))
    assert results["dataset"] == str(dataset_path)
    # Persisted dataset produces the same metrics as an in-memory run.
    in_memory = _run(count=150, seed=7, tmp_path=tmp_path)
    assert results["metrics"] == in_memory["metrics"]


def test_dataset_flag_reuses_existing_file(tmp_path: Path) -> None:
    dataset_path = tmp_path / "labeled_events.jsonl"
    dataset_path.write_text(
        "\n".join(benchmark._ev._generated_lines(90, seed=3)) + "\n", encoding="utf-8"
    )
    before = dataset_path.read_text(encoding="utf-8")
    args = [
        "--count",
        "5000",  # ignored: the persisted file is used as-is
        "--seed",
        "999",
        "--output",
        str(tmp_path / "r1.json"),
        "--baseline",
        str(tmp_path / "missing.json"),
        "--dataset",
        str(dataset_path),
    ]
    code = benchmark.main(args)
    assert code == benchmark.EXIT_OK
    assert dataset_path.read_text(encoding="utf-8") == before, "dataset must not be rewritten"
    first = cast(dict[str, Any], json.loads((tmp_path / "r1.json").read_text(encoding="utf-8")))
    assert first["count"] == 5000  # the requested count is still reported
    assert first["metrics"]["total_events"] == 90
    # A second run over the same file is byte-identical.
    args[5] = str(tmp_path / "r2.json")
    code = benchmark.main(args)
    assert code == benchmark.EXIT_OK
    second = cast(dict[str, Any], json.loads((tmp_path / "r2.json").read_text(encoding="utf-8")))
    assert first == second


@pytest.mark.slow
@pytest.mark.benchmark
def test_full_benchmark_run(capsys, tmp_path: Path) -> None:
    """Full 2000-event run: excluded from the default suite (--mark slow)."""
    code = benchmark.main(
        ["--count", "2000", "--seed", "1337", "--output", str(tmp_path / "full.json")]
    )
    assert code == benchmark.EXIT_OK
    results = cast(dict[str, Any], json.loads((tmp_path / "full.json").read_text(encoding="utf-8")))
    assert results["metrics"]["accuracy"] >= 0.7
