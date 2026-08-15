"""Performance scaling benchmark for the template pipeline.

Measures the throughput of ``reader -> normalizer -> template_engine`` (and,
with ``--clusters``, ``grouper.group_events``) across multiple dataset sizes
to verify the path scales roughly linearly (no hidden O(N^2) bottlenecks).

Usage:
    python scripts/benchmark_performance.py
    python scripts/benchmark_performance.py 1000 10000 50000
    PERF_BENCHMARK_SIZES="100,500" python scripts/benchmark_performance.py
    PERF_BENCHMARK_SIZES="100,500" python scripts/benchmark_performance.py --clusters

Exit codes:
    0 = success
    3 = processing error
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import sys
import tempfile
import tracemalloc
from pathlib import Path
from time import perf_counter
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

# Reuse the smoke script's synthetic mix and pipeline helpers (the script is
# import-safe: its CLI only runs under ``__main__``).
_spec = importlib.util.spec_from_file_location(
    "smoke_template_pipeline", PROJECT_ROOT / "scripts" / "smoke_template_pipeline.py"
)
assert _spec is not None and _spec.loader is not None
_smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_smoke)

from log_noise_reduction.config import (  # noqa: E402
    ConfigError,
    load_config,
    merge_with_defaults,
    validate_config,
)

EXIT_OK = 0
EXIT_PROCESSING_ERROR = 3

DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"
DEFAULT_SIZES = (1_000, 10_000, 50_000)
SIZES_ENV = "PERF_BENCHMARK_SIZES"


def _load_config() -> dict[str, Any]:
    config_path = Path(DEFAULT_CONFIG_PATH)
    try:
        return validate_config(merge_with_defaults(load_config(config_path)))
    except ConfigError as exc:
        raise ValueError(f"config error: {exc}") from exc


def _sizes_from_args(argv: list[str]) -> list[int]:
    if argv:
        sizes = argv
    elif SIZES_ENV in os.environ:
        sizes = [s.strip() for s in os.environ[SIZES_ENV].split(",") if s.strip()]
    else:
        return list(DEFAULT_SIZES)
    parsed: list[int] = []
    for raw in sizes:
        try:
            size = int(raw)
        except ValueError as exc:
            raise ValueError(f"invalid benchmark size: {raw!r}") from exc
        if size <= 0:
            raise ValueError(f"benchmark sizes must be positive, got {size}")
        parsed.append(size)
    return parsed


def _run_pass(
    tmp_path: str, config: dict[str, Any], with_clusters: bool
) -> tuple[int, int, int, int]:
    """Run the pipeline once over ``tmp_path``; return the summary counters.

    Returns ``(total_events, unique_templates, unique_signatures, clusters)``.
    """
    normalized: list[Any] = []
    processed = _smoke._process_events(
        _smoke.read_events([tmp_path], format_hint="auto"),
        config,
        collect_events=normalized if with_clusters else None,
    )
    summary = processed["summary"]
    clusters = _smoke.group_events(normalized, config) if with_clusters else []
    return (
        summary["total_events"],
        summary["unique_templates"],
        summary["unique_signatures"],
        len(clusters),
    )


def _benchmark_size(
    size: int, config: dict[str, Any], with_clusters: bool
) -> tuple[float, int, int, int, int, int]:
    """Run the pipeline over ``size`` synthetic events; return timings.

    Two passes over the same dataset: the first is timed WITHOUT tracemalloc
    so ``elapsed``/``Events/sec`` reflect true pipeline throughput, and the
    second runs under tracemalloc to capture peak memory (tracemalloc's
    per-allocation hooks would otherwise distort the timing by ~2x). With
    ``with_clusters`` the grouper runs inside both passes and the cluster
    count is returned.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", encoding="utf-8", delete=False) as fh:
        fh.write("\n".join(_smoke._benchmark_lines(size)) + "\n")
        tmp_path = fh.name
    try:
        start = perf_counter()
        total, templates, signatures, clusters = _run_pass(tmp_path, config, with_clusters)
        elapsed = perf_counter() - start
        tracemalloc.start()
        _run_pass(tmp_path, config, with_clusters)
        _current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    finally:
        os.unlink(tmp_path)
    return (elapsed, total, templates, signatures, clusters, peak)


def _run(
    sizes: list[int], config: dict[str, Any], with_clusters: bool
) -> list[tuple[int, float, int, int, int, int]]:
    """Run every size; return (size, elapsed, events/sec, templates, sigs, clusters, peak MB)."""
    results: list[tuple[int, float, int, int, int, int]] = []
    for size in sizes:
        elapsed, total, templates, _signatures, clusters, peak = _benchmark_size(
            size, config, with_clusters
        )
        events_per_second = int(total / elapsed) if elapsed > 0 else 0
        peak_mb = peak // (1024 * 1024)
        results.append((size, elapsed, events_per_second, templates, clusters, peak_mb))
    return results


def _format_table(
    results: list[tuple[int, float, int, int, int, int]],
    with_clusters: bool,
) -> str:
    if with_clusters:
        header = "| Events  | Time (s) | Events/sec | Templates | Clusters | Peak mem (MB) |"
        sep = "|---------|----------|------------|-----------|----------|---------------|"
    else:
        header = "| Events  | Time (s) | Events/sec | Templates | Peak mem (MB) |"
        sep = "|---------|----------|------------|-----------|---------------|"
    lines = [header, sep]
    for size, elapsed, eps, templates, clusters, peak_mb in results:
        if with_clusters:
            lines.append(
                f"| {size:,} | {elapsed:.2f} | {eps:,} | {templates} | {clusters} | {peak_mb} |"
            )
        else:
            lines.append(f"| {size:,} | {elapsed:.2f} | {eps:,} | {templates} | {peak_mb} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Run the scaling benchmark; returns the process exit code."""
    parser = argparse.ArgumentParser(
        description=(
            "Measure reader -> normalizer -> template_engine throughput across "
            "dataset sizes and print a Markdown scaling table."
        )
    )
    parser.add_argument(
        "sizes",
        nargs="*",
        type=int,
        help="Dataset sizes to benchmark (default: 1000, 10000, 50000; "
        f"override with the {SIZES_ENV} env var).",
    )
    parser.add_argument(
        "--clusters",
        action="store_true",
        help="Also run the grouper inside the timed window and report a "
        "Clusters column (grouping cost included in Events/sec).",
    )
    args = parser.parse_args(argv)

    try:
        config = _load_config()
        sizes = _sizes_from_args([str(s) for s in args.sizes])
        results = _run(sizes, config, args.clusters)
    except (OSError, ValueError) as exc:
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR

    print(_format_table(results, args.clusters))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
