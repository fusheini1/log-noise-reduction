"""Lightweight validation of scorer accuracy against labeled synthetic data.

Runs reader -> normalizer -> template_engine -> grouper -> scorer over labeled
synthetic auth logs (generated in memory, or read from a labeled JSONL file)
and compares each cluster's ``recommended_action`` against the majority label
of its member events. Metrics are reported globally and broken down per
``service`` (the cluster's ``service`` field) so precision/recall/F1 can be
inspected per component.

This is NOT the full Step 10 evaluation — no precision/recall tuning, no
threshold sweeps. It exists to catch gross regressions in scoring behavior.

Usage:
    python scripts/evaluate_scoring.py
    python scripts/evaluate_scoring.py --input data/benchmark/labeled_events.jsonl
    python scripts/evaluate_scoring.py --count 1000 --seed 1337 --output out/eval.json
    python scripts/evaluate_scoring.py --input data/benchmark/labeled_events.jsonl --no-output
    python scripts/evaluate_scoring.py --count 2000 --seed 7 \
        --per-service-output out/per_service.json
    python scripts/evaluate_scoring.py --count 1000 --seed 1337 --json \
        --per-category-output out/per_category.json
    python scripts/evaluate_scoring.py --count 1000 --seed 1337 \
        --baseline out/eval.json

Exit codes:
    0 = success
    3 = processing error
    4 = scoring regression vs baseline (--fail-on-regression)
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

_spec = importlib.util.spec_from_file_location(
    "generate_synthetic_logs", PROJECT_ROOT / "scripts" / "generate_synthetic_logs.py"
)
assert _spec is not None and _spec.loader is not None
_gen = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gen)

from log_noise_reduction.config import (  # noqa: E402
    ConfigError,
    load_config,
    merge_with_defaults,
    validate_config,
)
from log_noise_reduction.grouper import group_events  # noqa: E402
from log_noise_reduction.models import EventCluster, NormalizedEvent  # noqa: E402
from log_noise_reduction.normalizer import normalize_event  # noqa: E402
from log_noise_reduction.reader import read_events  # noqa: E402
from log_noise_reduction.scorer import score_clusters  # noqa: E402
from log_noise_reduction.template_engine import extract_template_and_signature  # noqa: E402

EXIT_OK = 0
EXIT_PROCESSING_ERROR = 3
EXIT_REGRESSION = 4

# A metric is a regression when it drops more than this much below baseline.
REGRESSION_THRESHOLD = 0.05

# Global metrics compared against the baseline for regression detection.
REGRESSION_METRICS = ("accuracy", "alert_f1")

DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"


def _load_config() -> dict[str, Any]:
    config_path = Path(DEFAULT_CONFIG_PATH)
    try:
        return validate_config(merge_with_defaults(load_config(config_path)))
    except ConfigError as exc:
        raise ValueError(f"config error: {exc}") from exc


def _generated_lines(count: int, seed: int) -> list[str]:
    """Generate labeled events in memory and serialize to JSONL lines."""
    events, _noise, _alert = _gen._generate_events(count, seed)
    return [json.dumps(event, sort_keys=True) for event in events]


def _run_pipeline(
    lines: list[str],
    config: dict[str, Any],
) -> tuple[list[EventCluster], dict[tuple[str, str], Counter]]:
    """Run the full pipeline; return (clusters, label counts per cluster key).

    ``lines`` are raw JSONL text lines; the reader parses each into a
    ``RawEvent`` whose ``fields`` carry the ``label`` (the generator emits a
    ``label`` key, which survives normalization into ``event.fields``).
    """
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", encoding="utf-8", delete=False) as fh:
        fh.write("\n".join(lines) + "\n")
        tmp_path = fh.name
    try:
        raw_events = list(read_events([tmp_path], format_hint="auto"))
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    normalized: list[NormalizedEvent] = []
    label_counts: dict[tuple[str, str], Counter] = {}
    for raw in raw_events:
        label = raw.fields.get("label", "")
        event = normalize_event(raw, config)
        template, signature = extract_template_and_signature(event, config)
        event.template = template
        event.signature = signature
        normalized.append(event)
        key = (event.signature, event.outcome)
        if label:
            label_counts.setdefault(key, Counter())[str(label)] += 1

    clusters = group_events(normalized, config)
    score_clusters(clusters, config)
    return clusters, label_counts


def _majority_label(counts: Counter) -> str:
    if not counts:
        return "unknown"
    return counts.most_common(1)[0][0]


def _ratio(numerator: int, denominator: int) -> float:
    """Safe ratio: 0.0 when the denominator is zero."""
    return numerator / denominator if denominator else 0.0


def _f1(precision: float, recall: float) -> float:
    """Harmonic mean; 0.0 when either is zero."""
    return 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0


def _new_counts() -> dict[str, int]:
    """A fresh confusion-matrix accumulator."""
    return {
        "true_positives": 0,
        "true_negatives": 0,
        "false_positives": 0,
        "false_negatives": 0,
    }


def _classify(label: str, action: str) -> str | None:
    """Return the confusion bucket for a (label, action) pair, or None if the
    cluster carries no usable label (e.g. malformed events with no label)."""
    if label == "alert" and action in ("alert", "review"):
        return "true_positives"
    if label == "noise" and action == "suppress":
        return "true_negatives"
    if label == "noise" and action in ("alert", "review"):
        return "false_positives"
    if label == "alert" and action == "suppress":
        return "false_negatives"
    return None


def _metrics_from_counts(counts: dict[str, int], total_clusters: int) -> dict[str, Any]:
    """Derive the full metric set from confusion counts."""
    tp = counts["true_positives"]
    tn = counts["true_negatives"]
    fp = counts["false_positives"]
    fn = counts["false_negatives"]
    accuracy = _ratio(tp + tn, total_clusters)
    noise_recall = _ratio(tn, tn + fp)
    alert_recall = _ratio(tp, tp + fn)
    noise_precision = _ratio(tn, tn + fn)
    alert_precision = _ratio(tp, tp + fp)
    noise_f1 = _f1(noise_precision, noise_recall)
    alert_f1 = _f1(alert_precision, alert_recall)
    return {
        "total_clusters": total_clusters,
        "noise_clusters": tn + fp,
        "alert_clusters": tp + fn,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "accuracy": round(accuracy, 4),
        "noise_recall": round(noise_recall, 4),
        "alert_recall": round(alert_recall, 4),
        "noise_precision": round(noise_precision, 4),
        "alert_precision": round(alert_precision, 4),
        "noise_f1": round(noise_f1, 4),
        "alert_f1": round(alert_f1, 4),
    }


def _evaluate(
    clusters: list[EventCluster],
    label_counts: dict[tuple[str, str], Counter],
) -> dict[str, Any]:
    """Compute global, per-service, and per-category confusion metrics.

    Every cluster is bucketed by its ``service`` and ``category`` fields so
    precision/recall/F1 can be reported per component as well as overall.
    Clusters with an unusable label count toward ``total_clusters``/accuracy
    but no TP/TN/FP/FN bucket.
    """
    global_counts = _new_counts()
    per_service_counts: dict[str, dict[str, int]] = {}
    per_service_total: dict[str, int] = {}
    per_category_counts: dict[str, dict[str, int]] = {}
    per_category_total: dict[str, int] = {}
    for cluster in clusters:
        label = _majority_label(label_counts.get((cluster.signature, cluster.outcome), Counter()))
        svc = cluster.service or "unknown"
        cat = cluster.category or "unknown"
        per_service_counts.setdefault(svc, _new_counts())
        per_service_total[svc] = per_service_total.get(svc, 0) + 1
        per_category_counts.setdefault(cat, _new_counts())
        per_category_total[cat] = per_category_total.get(cat, 0) + 1
        kind = _classify(label, cluster.recommended_action)
        if kind is None:
            continue
        global_counts[kind] += 1
        per_service_counts[svc][kind] += 1
        per_category_counts[cat][kind] += 1

    metrics = _metrics_from_counts(global_counts, len(clusters))
    metrics["total_events"] = sum(cluster.count for cluster in clusters)
    metrics["per_service"] = {
        svc: _metrics_from_counts(per_service_counts[svc], per_service_total[svc])
        for svc in sorted(per_service_total)
    }
    metrics["per_category"] = {
        cat: _metrics_from_counts(per_category_counts[cat], per_category_total[cat])
        for cat in sorted(per_category_total)
    }
    return metrics


def _print_summary(metrics: dict[str, Any]) -> None:
    print("=== SCORING EVALUATION ===")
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

    _print_breakdown_table("PER-SERVICE METRICS", metrics.get("per_service", {}), "service")
    _print_breakdown_table("PER-CATEGORY METRICS", metrics.get("per_category", {}), "category")


def _print_breakdown_table(title: str, breakdown: dict[str, Any], name_col: str) -> None:
    """Print one aligned metrics table, sorted by alert_f1 ascending."""
    if not breakdown:
        return
    print()
    print(f"=== {title} ===")
    print(
        f"{name_col:<18} {'clusters':>8} {'acc':>8} "
        f"{'n_recall':>8} {'a_recall':>8} {'n_f1':>8} {'a_f1':>8}"
    )

    def _f1_key(name: str) -> tuple[float, str]:
        # Missing/non-numeric alert_f1 is treated as the worst score (-1.0)
        # so the row surfaces at the top of the table.
        f1 = breakdown[name].get("alert_f1")
        if not isinstance(f1, (int, float)):
            f1 = -1.0
        return (float(f1), name)

    for name in sorted(breakdown, key=_f1_key):
        m = breakdown[name]
        print(
            f"{name:<18} {m['total_clusters']:>8} {m['accuracy']:>8.4f} "
            f"{m['noise_recall']:>8.4f} {m['alert_recall']:>8.4f} "
            f"{m['noise_f1']:>8.4f} {m['alert_f1']:>8.4f}"
        )


def _print_baseline_comparison(metrics: dict[str, Any], baseline: dict[str, Any]) -> None:
    """Print accuracy/alert_f1/noise_f1 deltas against a previous run."""
    print()
    print("=== BASELINE COMPARISON ===")
    print("| Metric     | Current | Baseline | Delta  |")
    print("|------------|---------|----------|--------|")
    for label, key in (
        ("Accuracy", "accuracy"),
        ("Alert F1", "alert_f1"),
        ("Noise F1", "noise_f1"),
    ):
        current = float(metrics.get(key, 0.0))
        base = float(baseline.get(key, 0.0))
        print(f"| {label:<10} | {current:>7.4f} | {base:>8.4f} | {current - base:+.4f} |")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run the pipeline on labeled synthetic auth logs and compare "
            "recommended_action against true labels (lightweight validation)."
        )
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Path to a labeled JSONL file (default: generate synthetic data in memory).",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=1000,
        help="Events to generate when --input is not provided (default: 1000).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=1337,
        help="Random seed for generation (default: 1337).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Path to write the metrics as JSON. Defaults to "
        "evaluation_metrics.json next to --input when --input is provided; "
        "no file is written for generated data unless this is set.",
    )
    parser.add_argument(
        "--no-output",
        action="store_true",
        help="Never write a metrics file, even when --input is provided.",
    )
    parser.add_argument(
        "--per-service-output",
        default=None,
        help="Path to write the per-service metrics as JSON "
        "(a mapping of service name to its metric set).",
    )
    parser.add_argument(
        "--per-category-output",
        default=None,
        help="Path to write the per-category metrics as JSON "
        "(a mapping of category name to its metric set).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print only the full metrics dictionary as JSON to stdout "
        "(no human-readable summary, tables, or status lines).",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to a previous metrics JSON; prints accuracy/alert_f1/noise_f1 "
        "deltas against the current run.",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 4 if accuracy or alert_f1 drops more than 0.05 "
        "below the --baseline values (requires --baseline).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="With --json, print the metrics dict as a single line instead of "
        "pretty-printed JSON (no effect otherwise).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the lightweight evaluation; returns the process exit code."""
    args = _parse_args(argv)
    try:
        config = _load_config()
        if args.input is not None:
            path = Path(args.input)
            if not path.is_file():
                raise ValueError(f"input file not found: {args.input}")
            lines = path.read_text(encoding="utf-8").splitlines()
        else:
            lines = _generated_lines(args.count, args.seed)
        clusters, label_counts = _run_pipeline(lines, config)
        metrics = _evaluate(clusters, label_counts)
        baseline: dict[str, Any] | None = None
        if args.baseline is not None:
            baseline_path = Path(args.baseline)
            if not baseline_path.is_file():
                raise ValueError(f"baseline file not found: {args.baseline}")
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR

    if args.json:
        # JSON-only mode: stdout carries nothing but the metrics dict.
        print(json.dumps(metrics, indent=None if args.compact else 2, sort_keys=True))
    else:
        _print_summary(metrics)
        if baseline is not None:
            _print_baseline_comparison(metrics, baseline)

    regression_keys = _regression_keys(metrics, baseline)
    if regression_keys:
        print(
            "REGRESSION DETECTED: scoring metrics dropped more than "
            f"{REGRESSION_THRESHOLD:.2f} vs baseline ({', '.join(regression_keys)}).",
            file=sys.stderr,
        )

    output_path = None
    if args.output is not None:
        output_path = Path(args.output)
    elif args.input is not None and not args.no_output:
        output_path = Path(args.input).parent / "evaluation_metrics.json"
    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(metrics, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        if not args.json:
            print(f"wrote metrics: {output_path}")
    if args.per_service_output is not None:
        per_service_path = Path(args.per_service_output)
        per_service_path.parent.mkdir(parents=True, exist_ok=True)
        per_service_path.write_text(
            json.dumps(metrics["per_service"], indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        if not args.json:
            print(f"wrote per-service metrics: {per_service_path}")
    if args.per_category_output is not None:
        per_category_path = Path(args.per_category_output)
        per_category_path.parent.mkdir(parents=True, exist_ok=True)
        per_category_path.write_text(
            json.dumps(metrics["per_category"], indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        if not args.json:
            print(f"wrote per-category metrics: {per_category_path}")
    if regression_keys and args.fail_on_regression:
        print("REGRESSION DETECTED: Exiting with code 4.", file=sys.stderr)
        return EXIT_REGRESSION
    return EXIT_OK


def _regression_keys(metrics: dict[str, Any], baseline: dict[str, Any] | None) -> list[str]:
    """Return the global metrics whose value dropped more than
    ``REGRESSION_THRESHOLD`` below the baseline (empty when no baseline)."""
    if baseline is None:
        return []
    keys: list[str] = []
    for key in REGRESSION_METRICS:
        current = float(metrics.get(key, 0.0))
        base = float(baseline.get(key, 0.0))
        if base - current > REGRESSION_THRESHOLD:
            keys.append(key)
    return keys


if __name__ == "__main__":
    sys.exit(main())
