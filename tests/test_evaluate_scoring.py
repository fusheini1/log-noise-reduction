"""Tests for the lightweight scoring-evaluation script
(``scripts/evaluate_scoring.py``).
"""

import importlib.util
import json
from pathlib import Path
from typing import Any, cast

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = PROJECT_ROOT / "scripts" / "evaluate_scoring.py"

_spec = importlib.util.spec_from_file_location("evaluate_scoring", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
evaluate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evaluate)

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


def _metrics(count: int = 300, seed: int = 1337) -> dict[str, Any]:
    """Run the pipeline directly and return the metrics dict."""
    config = evaluate._load_config()
    lines = evaluate._generated_lines(count, seed)
    clusters, label_counts = evaluate._run_pipeline(lines, config)
    return cast(dict[str, Any], evaluate._evaluate(clusters, label_counts))


def test_runs_successfully_with_generated_data(capsys) -> None:
    code = evaluate.main(["--count", "200", "--seed", "1"])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "SCORING EVALUATION" in out


def test_output_contains_all_required_metrics() -> None:
    assert set(_metrics()) == REQUIRED_METRICS


def test_accuracy_between_zero_and_one() -> None:
    metrics = _metrics()
    assert 0.0 <= metrics["accuracy"] <= 1.0


def test_tp_plus_fn_equals_alert_clusters() -> None:
    metrics = _metrics()
    assert metrics["true_positives"] + metrics["false_negatives"] == metrics["alert_clusters"]


def test_tn_plus_fp_equals_noise_clusters() -> None:
    metrics = _metrics()
    assert metrics["true_negatives"] + metrics["false_positives"] == metrics["noise_clusters"]


def test_exits_zero_on_success(capsys) -> None:
    assert evaluate.main(["--count", "100", "--seed", "7"]) == evaluate.EXIT_OK


def test_deterministic_output_for_same_seed() -> None:
    assert _metrics(count=300, seed=99) == _metrics(count=300, seed=99)


def test_output_json_file_written(tmp_path: Path, capsys) -> None:
    out_path = tmp_path / "eval.json"
    code = evaluate.main(["--count", "100", "--seed", "3", "--output", str(out_path)])
    assert code == evaluate.EXIT_OK
    data = cast(dict[str, Any], json.loads(out_path.read_text(encoding="utf-8")))
    assert set(data) == REQUIRED_METRICS


def test_precision_and_f1_present_and_in_range() -> None:
    metrics = _metrics()
    for key in ("noise_precision", "alert_precision", "noise_f1", "alert_f1"):
        assert key in metrics
        assert 0.0 <= metrics[key] <= 1.0


def _write_labeled_dataset(tmp_path: Path) -> Path:
    lines = evaluate._generated_lines(200, seed=5)
    path = tmp_path / "labeled_events.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_default_output_file_created_when_input_provided(tmp_path: Path, capsys) -> None:
    dataset = _write_labeled_dataset(tmp_path)
    code = evaluate.main(["--input", str(dataset)])
    assert code == evaluate.EXIT_OK
    expected = tmp_path / "evaluation_metrics.json"
    assert expected.is_file()
    data = cast(dict[str, Any], json.loads(expected.read_text(encoding="utf-8")))
    assert set(data) == REQUIRED_METRICS


def test_no_output_flag_prevents_file_creation(tmp_path: Path, capsys) -> None:
    dataset = _write_labeled_dataset(tmp_path)
    code = evaluate.main(["--input", str(dataset), "--no-output"])
    assert code == evaluate.EXIT_OK
    assert not (tmp_path / "evaluation_metrics.json").exists()


def test_generated_data_does_not_write_file_by_default(tmp_path: Path, capsys) -> None:
    code = evaluate.main(["--count", "100", "--seed", "3"])
    assert code == evaluate.EXIT_OK
    assert not (tmp_path / "evaluation_metrics.json").exists()


PER_SERVICE_KEYS = {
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
}


def test_per_service_key_present_with_services() -> None:
    per_service = _metrics()["per_service"]
    assert isinstance(per_service, dict)
    assert per_service, "expected at least one service in the breakdown"
    # The generator emits several distinct service values (auth-service,
    # health-check, sshd, api-gateway, backend, ...).
    assert len(per_service) >= 2


def test_per_service_entries_have_expected_keys() -> None:
    for svc, entry in _metrics()["per_service"].items():
        assert set(entry) == PER_SERVICE_KEYS, svc
        assert entry["total_clusters"] >= 1
        assert entry["true_positives"] + entry["false_negatives"] == entry["alert_clusters"], svc
        assert entry["true_negatives"] + entry["false_positives"] == entry["noise_clusters"], svc


def test_per_service_rates_in_range() -> None:
    for svc, entry in _metrics()["per_service"].items():
        for key in (
            "accuracy",
            "noise_recall",
            "alert_recall",
            "noise_precision",
            "alert_precision",
            "noise_f1",
            "alert_f1",
        ):
            assert 0.0 <= entry[key] <= 1.0, (svc, key)


def test_per_service_counts_roll_up_to_global() -> None:
    metrics = _metrics()
    per_service = metrics["per_service"]
    for key in (
        "true_positives",
        "true_negatives",
        "false_positives",
        "false_negatives",
        "noise_clusters",
        "alert_clusters",
    ):
        assert sum(entry[key] for entry in per_service.values()) == metrics[key], key
    assert (
        sum(entry["total_clusters"] for entry in per_service.values()) == metrics["total_clusters"]
    )


def test_summary_prints_per_service_table(capsys) -> None:
    code = evaluate.main(["--count", "200", "--seed", "11"])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "=== PER-SERVICE METRICS ===" in out
    assert "auth-service" in out


def _table_rows(out: str, header: str) -> list[list[str]]:
    """Extract the data rows under a ``=== HEADER ===`` table from stdout."""
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.startswith(header):
            rows: list[list[str]] = []
            for row in lines[i + 2 :]:
                if not row.strip():
                    break
                rows.append(row.split())
            return rows
    return []


def test_per_category_key_present_and_matches_categories() -> None:
    config = evaluate._load_config()
    lines = evaluate._generated_lines(300, seed=1337)
    clusters, label_counts = evaluate._run_pipeline(lines, config)
    metrics = evaluate._evaluate(clusters, label_counts)
    per_category = metrics["per_category"]
    assert isinstance(per_category, dict)
    assert per_category, "expected at least one category in the breakdown"
    categories = {c.category or "unknown" for c in clusters}
    assert set(per_category) == categories


def test_per_category_entries_have_expected_keys() -> None:
    for cat, entry in _metrics()["per_category"].items():
        assert set(entry) == PER_SERVICE_KEYS, cat
        assert entry["total_clusters"] >= 1
        assert entry["true_positives"] + entry["false_negatives"] == entry["alert_clusters"], cat
        assert entry["true_negatives"] + entry["false_positives"] == entry["noise_clusters"], cat


def test_per_category_counts_roll_up_to_global() -> None:
    metrics = _metrics()
    per_category = metrics["per_category"]
    for key in (
        "true_positives",
        "true_negatives",
        "false_positives",
        "false_negatives",
        "noise_clusters",
        "alert_clusters",
    ):
        assert sum(entry[key] for entry in per_category.values()) == metrics[key], key
    assert (
        sum(entry["total_clusters"] for entry in per_category.values()) == metrics["total_clusters"]
    )


def test_summary_prints_per_category_table(capsys) -> None:
    code = evaluate.main(["--count", "200", "--seed", "11"])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "=== PER-CATEGORY METRICS ===" in out


def _summary_metrics(capsys, count: int = 300, seed: int = 1337) -> tuple[dict[str, Any], str]:
    metrics = _metrics(count=count, seed=seed)
    evaluate._print_summary(metrics)
    return metrics, capsys.readouterr().out


def test_per_service_table_sorted_by_alert_f1_ascending(capsys) -> None:
    metrics, out = _summary_metrics(capsys)
    rows = _table_rows(out, "=== PER-SERVICE METRICS ===")
    assert rows, "expected per-service table rows"
    names = [row[0] for row in rows]
    expected_first = min(
        metrics["per_service"], key=lambda s: metrics["per_service"][s]["alert_f1"]
    )
    assert names[0] == expected_first
    f1s = [float(row[6]) for row in rows]
    assert f1s == sorted(f1s)


def test_per_category_table_sorted_by_alert_f1_ascending(capsys) -> None:
    metrics, out = _summary_metrics(capsys)
    rows = _table_rows(out, "=== PER-CATEGORY METRICS ===")
    assert rows, "expected per-category table rows"
    names = [row[0] for row in rows]
    expected_first = min(
        metrics["per_category"], key=lambda c: metrics["per_category"][c]["alert_f1"]
    )
    assert names[0] == expected_first
    f1s = [float(row[6]) for row in rows]
    assert f1s == sorted(f1s)


def test_per_service_output_flag_writes_file(tmp_path: Path, capsys) -> None:
    out_path = tmp_path / "nested" / "per_service.json"
    code = evaluate.main(["--count", "100", "--seed", "3", "--per-service-output", str(out_path)])
    assert code == evaluate.EXIT_OK
    assert out_path.is_file()
    data = cast(dict[str, Any], json.loads(out_path.read_text(encoding="utf-8")))
    assert data == _metrics(count=100, seed=3)["per_service"]
    out = capsys.readouterr().out
    assert "wrote per-service metrics" in out


def test_per_service_output_flag_combined_with_metrics_output(tmp_path: Path, capsys) -> None:
    metrics_path = tmp_path / "eval.json"
    per_service_path = tmp_path / "per_service.json"
    code = evaluate.main(
        [
            "--count",
            "100",
            "--seed",
            "3",
            "--output",
            str(metrics_path),
            "--per-service-output",
            str(per_service_path),
        ]
    )
    assert code == evaluate.EXIT_OK
    metrics_data = cast(dict[str, Any], json.loads(metrics_path.read_text(encoding="utf-8")))
    per_service_data = cast(
        dict[str, Any], json.loads(per_service_path.read_text(encoding="utf-8"))
    )
    assert per_service_data == metrics_data["per_service"]


def test_per_category_output_flag_writes_file(tmp_path: Path, capsys) -> None:
    out_path = tmp_path / "nested" / "per_category.json"
    code = evaluate.main(["--count", "100", "--seed", "3", "--per-category-output", str(out_path)])
    assert code == evaluate.EXIT_OK
    assert out_path.is_file()
    data = cast(dict[str, Any], json.loads(out_path.read_text(encoding="utf-8")))
    assert data == _metrics(count=100, seed=3)["per_category"]
    out = capsys.readouterr().out
    assert "wrote per-category metrics" in out


def test_json_mode_prints_only_metrics_dict(capsys) -> None:
    code = evaluate.main(["--count", "200", "--seed", "3", "--json"])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "SCORING EVALUATION" not in out
    assert "wrote" not in out
    data = cast(dict[str, Any], json.loads(out))
    assert set(data) == REQUIRED_METRICS


def test_json_mode_with_file_outputs(tmp_path: Path, capsys) -> None:
    metrics_path = tmp_path / "eval.json"
    per_service = tmp_path / "per_service.json"
    per_category = tmp_path / "per_category.json"
    code = evaluate.main(
        [
            "--count",
            "100",
            "--seed",
            "3",
            "--json",
            "--output",
            str(metrics_path),
            "--per-service-output",
            str(per_service),
            "--per-category-output",
            str(per_category),
        ]
    )
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    data = cast(dict[str, Any], json.loads(out))
    assert set(data) == REQUIRED_METRICS
    assert "wrote" not in out
    assert metrics_path.is_file()
    assert per_service.is_file()
    assert per_category.is_file()
    assert json.loads(metrics_path.read_text(encoding="utf-8")) == data


def test_baseline_comparison_table(tmp_path: Path, capsys) -> None:
    baseline = _metrics(count=200, seed=5)
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    code = evaluate.main(["--count", "200", "--seed", "5", "--baseline", str(baseline_path)])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "=== BASELINE COMPARISON ===" in out
    assert "| Metric     | Current | Baseline | Delta  |" in out
    for label in ("Accuracy", "Alert F1", "Noise F1"):
        assert label in out


def test_baseline_comparison_deltas(tmp_path: Path, capsys) -> None:
    current = _metrics(count=200, seed=5)
    baseline = _metrics(count=200, seed=6)
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    code = evaluate.main(["--count", "200", "--seed", "5", "--baseline", str(baseline_path)])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    for key in ("accuracy", "alert_f1", "noise_f1"):
        assert f"{current[key] - baseline[key]:+.4f}" in out


def test_baseline_missing_file_exits_processing_error(tmp_path: Path, capsys) -> None:
    code = evaluate.main(
        ["--count", "100", "--seed", "3", "--baseline", str(tmp_path / "nope.json")]
    )
    assert code == evaluate.EXIT_PROCESSING_ERROR
    err = capsys.readouterr().err
    assert "baseline file not found" in err


def test_json_mode_suppresses_baseline_table(tmp_path: Path, capsys) -> None:
    baseline = _metrics(count=100, seed=3)
    baseline_path = tmp_path / "baseline.json"
    baseline_path.write_text(json.dumps(baseline), encoding="utf-8")
    code = evaluate.main(
        ["--count", "100", "--seed", "3", "--json", "--baseline", str(baseline_path)]
    )
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "BASELINE COMPARISON" not in out
    assert json.loads(out) == baseline


def _write_baseline(tmp_path: Path, baseline: dict[str, Any]) -> Path:
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps(baseline), encoding="utf-8")
    return path


def test_fail_on_regression_exits_4_when_metrics_drop(tmp_path: Path, capsys) -> None:
    current = _metrics(count=300, seed=1337)
    # Guard the scenario: the current run must be well below the 1.0 baseline.
    assert current["accuracy"] < 0.95
    assert current["alert_f1"] < 0.95
    baseline_path = _write_baseline(tmp_path, {"accuracy": 1.0, "alert_f1": 1.0, "noise_f1": 1.0})
    code = evaluate.main(
        [
            "--count",
            "300",
            "--seed",
            "1337",
            "--baseline",
            str(baseline_path),
            "--fail-on-regression",
        ]
    )
    assert code == evaluate.EXIT_REGRESSION
    assert code == 4
    err = capsys.readouterr().err
    assert "REGRESSION DETECTED: Exiting with code 4." in err


def test_fail_on_regression_exits_0_when_stable(tmp_path: Path, capsys) -> None:
    current = _metrics(count=200, seed=5)
    baseline_path = _write_baseline(tmp_path, current)
    code = evaluate.main(
        [
            "--count",
            "200",
            "--seed",
            "5",
            "--baseline",
            str(baseline_path),
            "--fail-on-regression",
        ]
    )
    assert code == evaluate.EXIT_OK
    err = capsys.readouterr().err
    assert "REGRESSION DETECTED" not in err


def test_regression_warning_printed_without_flag(tmp_path: Path, capsys) -> None:
    baseline_path = _write_baseline(tmp_path, {"accuracy": 1.0, "alert_f1": 1.0, "noise_f1": 1.0})
    code = evaluate.main(["--count", "300", "--seed", "1337", "--baseline", str(baseline_path)])
    assert code == evaluate.EXIT_OK
    err = capsys.readouterr().err
    assert "REGRESSION DETECTED" in err
    assert "Exiting with code 4" not in err


def test_compact_json_is_single_line(capsys) -> None:
    code = evaluate.main(["--count", "200", "--seed", "3", "--json", "--compact"])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    # Single-line JSON: the only newline is the trailing one from print().
    assert out.count("\n") == 1
    assert out.endswith("\n")
    assert json.loads(out) == _metrics(count=200, seed=3)


def test_compact_without_json_has_no_effect(capsys) -> None:
    code = evaluate.main(["--count", "200", "--seed", "3", "--compact"])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "SCORING EVALUATION" in out
    assert "=== PER-SERVICE METRICS ===" in out


def test_default_json_is_multiline(capsys) -> None:
    code = evaluate.main(["--count", "200", "--seed", "3", "--json"])
    assert code == evaluate.EXIT_OK
    out = capsys.readouterr().out
    assert "\n" in out
    assert json.loads(out) == _metrics(count=200, seed=3)


def test_baseline_file_is_committed_and_valid() -> None:
    baseline_path = PROJECT_ROOT / "data" / "benchmark" / "baseline_metrics.json"
    assert baseline_path.is_file()
    data = cast(dict[str, Any], json.loads(baseline_path.read_text(encoding="utf-8")))
    assert set(data) == REQUIRED_METRICS
    assert 0.0 <= data["accuracy"] <= 1.0
