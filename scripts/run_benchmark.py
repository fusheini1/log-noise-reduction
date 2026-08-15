"""Formal benchmark orchestrator for the log noise reduction pipeline.

Runs the full pipeline (reader -> normalizer -> template_engine -> grouper ->
scorer) over a labeled synthetic dataset, computes confusion metrics, compares
them against a committed baseline, and optionally enforces a regression gate
for CI/CD. This is the *formal* benchmark entry point, distinct from
``evaluate_scoring.py`` (a lightweight diagnostic tool for quick checks): the
benchmark writes structured results to a file, supports a verbose per-scenario
analysis, and can fail the build when scoring regresses.

The pipeline and metrics logic are reused from ``evaluate_scoring.py`` so both
scripts share a single source of truth for generation, scoring math, and
regression thresholds.

Usage:
    python scripts/run_benchmark.py
    python scripts/run_benchmark.py --count 2000 --seed 1337
    python scripts/run_benchmark.py --count 200 --seed 7 --verbose
    python scripts/run_benchmark.py --fail-on-regression
    python scripts/run_benchmark.py --dataset data/benchmark/labeled_events.jsonl

Exit codes:
    0 = success
    1 = input/generation error
    2 = configuration error
    3 = processing error
    4 = regression detected (--fail-on-regression)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Reuse the generator and evaluation internals (pipeline run, metric math,
# regression detection) from evaluate_scoring.py.
_eval_spec = importlib.util.spec_from_file_location(
    "evaluate_scoring", PROJECT_ROOT / "scripts" / "evaluate_scoring.py"
)
assert _eval_spec is not None and _eval_spec.loader is not None
_ev = importlib.util.module_from_spec(_eval_spec)
_eval_spec.loader.exec_module(_ev)

from log_noise_reduction.models import EventCluster  # noqa: E402

EXIT_OK = 0
EXIT_INPUT_ERROR = 1
EXIT_CONFIG_ERROR = 2
EXIT_PROCESSING_ERROR = 3
EXIT_REGRESSION = 4

DEFAULT_OUTPUT = PROJECT_ROOT / "data" / "benchmark" / "benchmark_results.json"
DEFAULT_BASELINE = PROJECT_ROOT / "data" / "benchmark" / "baseline_metrics.json"


def _scenario_breakdown(
    clusters: list[EventCluster],
    label_counts: dict[tuple[str, str], Counter],
) -> dict[str, dict[str, Any]]:
    """Group clusters by (category, majority label) for the verbose report."""
    scenarios: dict[tuple[str, str], dict[str, Any]] = {}
    for cluster in clusters:
        label = _ev._majority_label(
            label_counts.get((cluster.signature, cluster.outcome), Counter())
        )
        key = (cluster.category, label)
        entry = scenarios.setdefault(
            key,
            {"events": 0, "clusters": 0, "suppress": 0, "review": 0, "alert": 0, "correct": 0},
        )
        entry["events"] += cluster.count
        entry["clusters"] += 1
        entry[cluster.recommended_action] += 1
        if (label == "noise" and cluster.recommended_action == "suppress") or (
            label == "alert" and cluster.recommended_action in ("alert", "review")
        ):
            entry["correct"] += 1
    return {
        f"{category} / {label}": entry for (category, label), entry in sorted(scenarios.items())
    }


def _print_summary(metrics: dict[str, Any]) -> None:
    print("=== BENCHMARK RESULTS ===")
    print(f"total events:   {metrics['total_events']}")
    print(f"total clusters: {metrics['total_clusters']}")
    print(f"noise clusters: {metrics['noise_clusters']}")
    print(f"alert clusters: {metrics['alert_clusters']}")
    print(f"true positives: {metrics['true_positives']}")
    print(f"true negatives: {metrics['true_negatives']}")
    print(f"false positives:{metrics['false_positives']}")
    print(f"false negatives:{metrics['false_negatives']}")
    print(f"accuracy:       {metrics['accuracy']:.4f}")
    print(f"noise recall:   {metrics['noise_recall']:.4f}")
    print(f"alert recall:   {metrics['alert_recall']:.4f}")
    print(f"noise precision:{metrics['noise_precision']:.4f}")
    print(f"alert precision:{metrics['alert_precision']:.4f}")
    print(f"noise f1:       {metrics['noise_f1']:.4f}")
    print(f"alert f1:       {metrics['alert_f1']:.4f}")


def _print_scenarios(
    clusters: list[EventCluster],
    label_counts: dict[tuple[str, str], Counter],
) -> None:
    print()
    print("=== PER-SCENARIO ANALYSIS (verbose) ===")
    print(
        f"{'scenario':<30} {'events':>8} {'clusters':>8} "
        f"{'supp':>5} {'rev':>5} {'alert':>5} {'ok':>5}"
    )
    for scenario, entry in _scenario_breakdown(clusters, label_counts).items():
        print(
            f"{scenario:<30} {entry['events']:>8} {entry['clusters']:>8} "
            f"{entry['suppress']:>5} {entry['review']:>5} {entry['alert']:>5} "
            f"{entry['correct']:>5}"
        )
    print()
    print("alert cluster details:")
    for cluster in sorted(clusters, key=lambda c: -c.count):
        label = _ev._majority_label(
            label_counts.get((cluster.signature, cluster.outcome), Counter())
        )
        if label != "alert":
            continue
        reasons = ",".join(cluster.reasons) or "-"
        print(
            f"  service={cluster.service:<18} category={cluster.category:<16} "
            f"action={cluster.recommended_action:<8} count={cluster.count:<4} "
            f"principals={cluster.distinct_principals:<3} ips={cluster.distinct_ips:<3} "
            f"reasons={reasons}"
        )


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Formal benchmark: run the full pipeline over labeled synthetic "
            "auth logs, compare scoring metrics against a committed baseline, "
            "and optionally enforce a regression gate."
        )
    )
    parser.add_argument(
        "--count",
        type=int,
        default=2000,
        help="Number of events to generate (default: 2000).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=1337,
        help="Random seed for deterministic generation (default: 1337).",
    )
    parser.add_argument(
        "--dataset",
        default=None,
        help="Path to a persisted labeled JSONL corpus. If the file exists it "
        "is used as-is (--count/--seed ignored); if not, --count/--seed events "
        "are generated and written there for reuse across runs.",
    )
    parser.add_argument(
        "--output",
        default=str(DEFAULT_OUTPUT),
        help=f"Path to write benchmark results JSON (default: {DEFAULT_OUTPUT}).",
    )
    parser.add_argument(
        "--baseline",
        default=str(DEFAULT_BASELINE),
        help=f"Path to baseline metrics JSON (default: {DEFAULT_BASELINE}).",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 4 if accuracy or alert_f1 drops more than 0.05 below the baseline.",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print a per-scenario analysis breakdown.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the formal benchmark; returns the process exit code."""
    args = _parse_args(argv)

    if args.count < 1:
        print(f"input error: --count must be >= 1 (got {args.count})", file=sys.stderr)
        return EXIT_INPUT_ERROR

    dataset_path = Path(args.dataset) if args.dataset else None

    try:
        config = _ev._load_config()
    except ValueError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    try:
        if dataset_path is not None and dataset_path.is_file():
            # Reuse the persisted corpus (--count/--seed are ignored).
            lines = dataset_path.read_text(encoding="utf-8").splitlines()
        else:
            lines = _ev._generated_lines(args.count, args.seed)
            if dataset_path is not None:
                dataset_path.parent.mkdir(parents=True, exist_ok=True)
                dataset_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
                print(f"wrote dataset: {dataset_path}")
        clusters, label_counts = _ev._run_pipeline(lines, config)
        metrics = _ev._evaluate(clusters, label_counts)
    except (OSError, ValueError) as exc:
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR

    baseline_path = Path(args.baseline)
    baseline: dict[str, Any] | None = None
    if baseline_path.is_file():
        try:
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(
                f"processing error: cannot read baseline {baseline_path}: {exc}",
                file=sys.stderr,
            )
            return EXIT_PROCESSING_ERROR
    else:
        print(
            f"warning: baseline file not found: {baseline_path} — skipping comparison",
            file=sys.stderr,
        )

    regression_keys = _ev._regression_keys(metrics, baseline)
    results: dict[str, Any] = {
        "count": args.count,
        "seed": args.seed,
        "dataset": str(dataset_path) if dataset_path is not None else None,
        "metrics": metrics,
        "baseline": baseline,
        "regression": bool(regression_keys),
        "regression_keys": regression_keys,
    }

    output_path = Path(args.output)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    except OSError as exc:
        print(
            f"processing error: cannot write output {output_path}: {exc}",
            file=sys.stderr,
        )
        return EXIT_PROCESSING_ERROR
    print(f"wrote benchmark results: {output_path}")

    _print_summary(metrics)
    if args.verbose:
        _print_scenarios(clusters, label_counts)

    if regression_keys:
        print(
            "REGRESSION DETECTED: scoring metrics dropped more than "
            f"{_ev.REGRESSION_THRESHOLD:.2f} vs baseline ({', '.join(regression_keys)}).",
            file=sys.stderr,
        )
        if args.fail_on_regression:
            print("REGRESSION DETECTED: Exiting with code 4.", file=sys.stderr)
            return EXIT_REGRESSION
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
