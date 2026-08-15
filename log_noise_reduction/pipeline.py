"""Pipeline orchestration for the production CLI.

Wires the full pipeline together: reader -> normalizer -> template_engine ->
grouper -> scorer -> reporter, with optional malformed-line capture and
rare-cluster marking. Kept separate from :mod:`log_noise_reduction.cli` so
the argument parsing stays thin and the orchestration is directly testable.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Any

from .config import ConfigError, load_config, merge_with_defaults, validate_config
from .grouper import group_events
from .models import RawEvent
from .normalizer import normalize_event
from .reader import read_events
from .reporter import (
    build_grouped_output,
    build_metrics_dict,
    build_pipeline_summary,
    write_json_output,
    write_markdown_report,
)
from .scorer import score_clusters
from .template_engine import extract_template_and_signature

EXIT_OK = 0
EXIT_INPUT_ERROR = 1
EXIT_CONFIG_ERROR = 2
EXIT_PROCESSING_ERROR = 3

#: Default temporal grouping window (seconds). Accepted for CLI compatibility;
#: temporal grouping is not implemented yet (a warning is logged when the
#: user explicitly overrides it).
DEFAULT_TIME_WINDOW = 300

logger = logging.getLogger("log_noise_reduction.pipeline")


def _flatten_inputs(raw_inputs: Any) -> list[str]:
    """Flatten ``--input`` values (append + nargs='+') into a list of paths.

    Returns ``["-"]`` (stdin) when nothing was provided.
    """
    inputs: list[str] = []
    if raw_inputs:
        for group in raw_inputs:
            if isinstance(group, (list, tuple)):
                inputs.extend(str(item) for item in group)
            else:
                inputs.append(str(group))
    if not inputs:
        inputs = ["-"]
    return inputs


def _write_malformed_output(path: str, malformed: list[RawEvent]) -> None:
    """Write malformed events as JSON Lines (line_number/source_file/raw/errors)."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for event in malformed:
            record = {
                "line_number": event.line_number,
                "source_file": event.source_file,
                "raw": event.raw,
                "errors": list(event.errors),
            }
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _write_metrics_output(path: str, grouped: Any) -> None:
    """Write the reporter metrics dict as pretty-printed JSON."""
    metrics_path = Path(path)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.write_text(
        json.dumps(build_metrics_dict(grouped), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def _mark_rare_clusters(clusters: list[Any], min_cluster_size: int) -> None:
    """Tag clusters below ``min_cluster_size`` as ``rare`` (still included)."""
    if min_cluster_size <= 1:
        return
    for cluster in clusters:
        if cluster.count < min_cluster_size and "rare" not in cluster.tags:
            cluster.tags.append("rare")


def run_pipeline(args: argparse.Namespace) -> int:
    """Run the full pipeline according to ``args``; return the exit code.

    Exit codes: 0 success, 1 input error, 2 configuration error,
    3 processing error.
    """
    # --- Configuration -----------------------------------------------------
    config_path = Path(args.config)
    logger.info("loading configuration from %s", config_path)
    try:
        config = validate_config(merge_with_defaults(load_config(config_path)))
    except ConfigError as exc:
        logger.error("configuration error: %s", exc)
        print(f"configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    if args.template_mode is not None:
        config["templates"]["mode"] = args.template_mode

    if args.time_window != DEFAULT_TIME_WINDOW:
        logger.warning("--time-window temporal grouping is not yet implemented; ignoring it")

    # --- Input -------------------------------------------------------------
    inputs = _flatten_inputs(args.input)
    logger.info("reading %d input source(s): %s", len(inputs), ", ".join(inputs))
    try:
        events = read_events(inputs, format_hint=args.format)
    except (FileNotFoundError, OSError) as exc:
        logger.error("input error: %s", exc)
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR

    # --- Read / normalize / templatize -------------------------------------
    normalized_events: list[Any] = []
    malformed: list[RawEvent] = []
    total_lines = 0
    parsed_events = 0
    malformed_events = 0
    try:
        for raw in events:
            total_lines += 1
            if raw.parsed:
                parsed_events += 1
            else:
                malformed_events += 1
                if args.malformed_output is not None:
                    malformed.append(raw)
            normalized = normalize_event(raw, config)
            template, signature = extract_template_and_signature(normalized, config)
            normalized.template = template
            normalized.signature = signature
            normalized_events.append(normalized)
    except FileNotFoundError as exc:
        logger.error("input error: %s", exc)
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except OSError as exc:
        logger.error("input error: %s", exc)
        print(f"input error: {exc}", file=sys.stderr)
        return EXIT_INPUT_ERROR
    except Exception as exc:  # normalization / template extraction failure
        logger.exception("processing error: %s", exc)
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR

    logger.info(
        "normalized %d events (%d parsed, %d malformed)",
        total_lines,
        parsed_events,
        malformed_events,
    )

    # --- Group / score ------------------------------------------------------
    try:
        clusters = group_events(normalized_events, config)
    except Exception as exc:  # grouping failure
        logger.exception("processing error: %s", exc)
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR
    logger.info("grouped events into %d cluster(s)", len(clusters))

    try:
        score_clusters(clusters, config)
    except Exception as exc:  # scoring failure
        logger.exception("processing error: %s", exc)
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR
    logger.info("scored %d cluster(s)", len(clusters))

    _mark_rare_clusters(clusters, args.min_cluster_size)

    # --- Report -------------------------------------------------------------
    summary = build_pipeline_summary(
        input_files=inputs,
        total_lines=total_lines,
        parsed_events=parsed_events,
        malformed_events=malformed_events,
        ignored_events=0,
        clusters=clusters,
        deterministic=args.deterministic,
    )
    grouped = build_grouped_output(summary, clusters, deterministic=args.deterministic)

    try:
        write_json_output(Path(args.output), grouped, config)
    except OSError as exc:
        logger.error("output error: %s", exc)
        print(f"output error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR

    if args.report is not None:
        write_markdown_report(Path(args.report), grouped)
        logger.info("wrote Markdown report to %s", args.report)
    if args.metrics is not None:
        _write_metrics_output(args.metrics, grouped)
        logger.info("wrote metrics to %s", args.metrics)
    if args.malformed_output is not None:
        _write_malformed_output(args.malformed_output, malformed)
        logger.info("wrote %d malformed line(s) to %s", len(malformed), args.malformed_output)

    logger.info(
        "pipeline complete: %d lines, %d clusters, %d suppressed, %d review, %d alert, "
        "reduction %.2f%%",
        total_lines,
        len(clusters),
        summary.suppressed_events,
        summary.review_events,
        summary.alert_events,
        summary.reduction_rate * 100,
    )
    return EXIT_OK
