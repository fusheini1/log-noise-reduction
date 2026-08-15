"""Developer smoke script for the template pipeline.

Runs ``reader -> normalizer -> template_engine`` over ``config/default.json``
(or a custom config) and writes a JSON summary of template / signature /
category / severity counts. With ``--events-output`` it also writes an
optional privacy-safe per-event JSONL debug file (``--debug-include-message``
opts into raw message/fields). ``--benchmark`` instead generates a synthetic
dataset and reports throughput. This is NOT the production CLI: no grouping,
scoring, or final reporting.

Exit codes:
    0 = success
    1 = input error
    2 = config error
    3 = processing error
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from collections.abc import Iterable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from log_noise_reduction.config import (  # noqa: E402
    ConfigError,
    load_config,
    merge_with_defaults,
    validate_config,
)
from log_noise_reduction.grouper import group_events  # noqa: E402
from log_noise_reduction.models import RawEvent  # noqa: E402
from log_noise_reduction.normalizer import normalize_event  # noqa: E402
from log_noise_reduction.reader import read_events  # noqa: E402
from log_noise_reduction.reporter import (  # noqa: E402
    build_grouped_output,
    build_metrics_dict,
    build_pipeline_summary,
    write_markdown_report,
)
from log_noise_reduction.scorer import score_clusters  # noqa: E402
from log_noise_reduction.template_engine import extract_template_and_signature  # noqa: E402

EXIT_OK = 0
EXIT_INPUT_ERROR = 1
EXIT_CONFIG_ERROR = 2
EXIT_PROCESSING_ERROR = 3

DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"
DEFAULT_OUTPUT_PATH = PROJECT_ROOT / "out" / "smoke_template_summary.json"

# Locks the shape of the smoke summary JSON. ``events_output`` is optional
# (string when present). This is a plain Python structure used by
# ``tests/test_smoke_summary_schema.py`` — no external schema library.
SMOKE_SUMMARY_SCHEMA = {
    "generated_at": str,
    "config_file": str,
    "input_source": str,
    "template_mode": str,
    "events_output": str,  # optional key
    "clusters_output": str,  # optional key
    "report_output": str,  # optional key
    "summary": {
        "total_events": int,
        "parsed_events": int,
        "malformed_events": int,
        "skipped_events": int,
        "unique_templates": int,
        "unique_signatures": int,
        "cluster_count": int,  # optional key (present when --clusters-output is used)
    },
    "signature_counts": dict,
    "template_counts": dict,
    "category_counts": dict,
    "severity_counts": dict,
}


def _utc_now() -> str:
    """Current UTC time in the project's ISO 8601 millisecond format."""
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _synthetic_lines() -> list[str]:
    """Small built-in GCP-style JSONL dataset for instant smoke runs."""
    successes = [
        {
            "timestamp": f"2026-01-15T09:00:0{i}Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.auth.login",
            "outcome": "success",
            "protoPayload": {
                "authenticationInfo": {"principalEmail": f"user{i}@example.com"},
                "requestMetadata": {"callerIp": f"203.0.113.{10 + i}"},
                "requestId": f"3b2f7f06-000{i}-4000-8000-00000000000{i}",
            },
        }
        for i in (1, 2, 3)
    ]
    failures = [
        {
            "timestamp": f"2026-01-15T09:10:0{i}Z",
            "severity": "ERROR",
            "service": "google.cloud.audit",
            "methodName": "google.auth.login",
            "outcome": "failure",
            "status": {"message": "invalid_password"},
            "protoPayload": {
                "authenticationInfo": {"principalEmail": f"spray{i}@example.com"},
                "requestMetadata": {"callerIp": "203.0.113.99"},
                "requestId": f"3b2f7f06-001{i}-4000-8000-00000000001{i}",
            },
        }
        for i in (1, 2)
    ]
    token_refreshes = [
        {
            "timestamp": f"2026-01-15T09:20:0{i}Z",
            "severity": "INFO",
            "service": "google.cloud.audit",
            "methodName": "google.iam.serviceaccounts.signJwt",
            "message": "service account token refresh completed",
            "protoPayload": {
                "authenticationInfo": {
                    "principalEmail": "svc-pipeline@proj.iam.gserviceaccount.com"
                },
                "requestId": f"3b2f7f06-002{i}-4000-8000-00000000002{i}",
            },
        }
        for i in (1, 2)
    ]
    health_checks = [
        {
            "timestamp": f"2026-01-15T09:30:0{i}Z",
            "severity": "INFO",
            "service": "gke-container",
            "message": "health check passed",
        }
        for i in (1, 2)
    ]
    extra = [
        "{invalid json",
        {
            "severity": "WARNING",
            "service": "worker",
            "message": "queue backlog exceeded threshold",
        },
    ]
    lines = successes + failures + token_refreshes + health_checks + extra
    return [json.dumps(line) if isinstance(line, dict) else line for line in lines]


def _synthetic_events(format_hint: str) -> list[RawEvent]:
    """Feed the built-in dataset through the reader via a temp JSONL file."""
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", encoding="utf-8", delete=False) as fh:
        fh.write("\n".join(_synthetic_lines()) + "\n")
        tmp_path = fh.name
    try:
        return list(read_events([tmp_path], format_hint=format_hint))
    finally:
        os.unlink(tmp_path)


DEBUG_ALLOWED_FIELDS = {
    "line_number",
    "source_file",
    "parsed",
    "category",
    "severity",
    "service",
    "outcome",
    "template",
    "signature",
    "template_mode",
    "error",
}

DEBUG_FORBIDDEN_FIELDS = {
    "raw",
    "message",
    "fields",
    "principal",
    "user",
    "email",
    "ip",
    "callerIp",
    "request_id",
    "session_id",
    "token",
    "authorization",
    "protoPayload",
}


def _debug_record(
    raw: RawEvent,
    normalized: Any,
    template: str | None,
    signature: str | None,
    template_mode: str,
    include_message: bool,
) -> dict[str, Any]:
    """Per-event debug record.

    By default only ``DEBUG_ALLOWED_FIELDS`` are emitted — high-cardinality or
    sensitive values (raw text, message, principal, IPs, request IDs, tokens,
    ...) are never included. With ``include_message=True`` the normalized
    ``message`` and ``fields`` are added (opt-in, for deep debugging).
    Malformed events are included with ``parsed=False`` and null
    template/signature.
    """
    record: dict[str, Any] = {
        "line_number": raw.line_number,
        "source_file": raw.source_file,
        "parsed": raw.parsed,
        "template_mode": template_mode,
    }
    if not raw.parsed:
        record["error"] = raw.errors[0].split(":", 1)[0] if raw.errors else "parse_error"
        record["template"] = None
        record["signature"] = None
        if include_message:
            record["message"] = raw.raw
        return record
    record.update(
        {
            "category": normalized.category,
            "severity": normalized.severity,
            "service": normalized.service,
            "outcome": normalized.outcome,
            "template": template,
            "signature": signature,
        }
    )
    if include_message:
        record["message"] = normalized.message
        record["fields"] = normalized.fields
    return record


def _write_events_output(
    events: Iterable[RawEvent],
    config: dict[str, Any],
    events_output: str,
    template_mode: str,
    include_message: bool,
) -> None:
    """Write one JSON line per processed event, streaming.

    Supports ``-`` for stdout. Parent directories are created on demand.
    Privacy-safe unless ``include_message`` is explicitly requested.
    """
    if events_output == "-":
        stream = sys.stdout
    else:
        path = Path(events_output)
        path.parent.mkdir(parents=True, exist_ok=True)
        stream = path.open("w", encoding="utf-8")
    try:
        for raw in events:
            normalized = normalize_event(raw, config)
            template, signature = extract_template_and_signature(normalized, config)
            stream.write(
                json.dumps(
                    _debug_record(
                        raw, normalized, template, signature, template_mode, include_message
                    ),
                    sort_keys=True,
                    ensure_ascii=False,
                )
                + "\n"
            )
    finally:
        if events_output != "-":
            stream.close()


BENCHMARK_DEFAULT_SIZE = 10_000
BENCHMARK_SIZE_ENV = "SMOKE_BENCHMARK_SIZE"


def _benchmark_lines(count: int) -> list[str]:
    """Deterministic synthetic benchmark dataset (in-memory).

    Mix: 60% successful logins, 20% failures (invalid_password), 10% token
    refreshes, 10% health checks. High-cardinality values vary per event so
    template explosion would be visible in the unique-template count.
    """
    successes = count * 60 // 100
    failures = count * 20 // 100
    refreshes = count * 10 // 100
    health = count - successes - failures - refreshes
    lines: list[str] = []
    for i in range(successes):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-02-{1 + i % 28:02d}T09:00:00Z",
                    "severity": "INFO",
                    "service": "google.cloud.audit",
                    "methodName": "google.auth.login",
                    "outcome": "success",
                    "protoPayload": {
                        "authenticationInfo": {"principalEmail": f"user{i}@example.com"},
                        "requestMetadata": {"callerIp": f"198.51.100.{i % 254 + 1}"},
                        "requestId": f"3b2f7f06-{i:04x}-4000-8000-000000000000",
                    },
                }
            )
        )
    for i in range(failures):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-02-{1 + i % 28:02d}T09:10:00Z",
                    "severity": "ERROR",
                    "service": "google.cloud.audit",
                    "methodName": "google.auth.login",
                    "outcome": "failure",
                    "status": {"message": "invalid_password"},
                    "protoPayload": {
                        "authenticationInfo": {"principalEmail": f"spray{i}@example.com"},
                        "requestMetadata": {"callerIp": "203.0.113.99"},
                        "requestId": f"3b2f7f06-{i:04x}-4000-8000-100000000000",
                    },
                }
            )
        )
    for i in range(refreshes):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-02-{1 + i % 28:02d}T09:20:00Z",
                    "severity": "INFO",
                    "service": "google.cloud.audit",
                    "methodName": "google.iam.serviceaccounts.signJwt",
                    "message": "service account token refresh completed",
                    "protoPayload": {
                        "authenticationInfo": {
                            "principalEmail": "svc-pipeline@proj.iam.gserviceaccount.com"
                        },
                        "requestId": f"3b2f7f06-{i:04x}-4000-8000-200000000000",
                    },
                }
            )
        )
    for i in range(health):
        lines.append(
            json.dumps(
                {
                    "timestamp": f"2026-02-{1 + i % 28:02d}T09:30:00Z",
                    "severity": "INFO",
                    "service": "gke-container",
                    "message": "health check passed",
                }
            )
        )
    return lines


def _benchmark_size() -> int:
    """Benchmark size from ``SMOKE_BENCHMARK_SIZE``, default 10,000."""
    raw = os.environ.get(BENCHMARK_SIZE_ENV)
    if raw is None:
        return BENCHMARK_DEFAULT_SIZE
    try:
        size = int(raw)
    except ValueError as exc:
        raise ValueError(f"{BENCHMARK_SIZE_ENV} must be an integer, got {raw!r}") from exc
    if size <= 0:
        raise ValueError(f"{BENCHMARK_SIZE_ENV} must be positive, got {size}")
    return size


def _run_benchmark(config: dict[str, Any]) -> dict[str, Any]:
    """Generate synthetic data and time the full pipeline; return the report.

    Includes reader -> normalizer -> template_engine -> grouper (grouping
    time is part of the elapsed total; ``unique_clusters`` reports how many
    clusters grouping produced).
    """
    size = _benchmark_size()
    with tempfile.NamedTemporaryFile("w", suffix=".jsonl", encoding="utf-8", delete=False) as fh:
        fh.write("\n".join(_benchmark_lines(size)) + "\n")
        tmp_path = fh.name
    try:
        start = perf_counter()
        events = read_events([tmp_path], format_hint="auto")
        normalized_events: list[Any] = []
        processed = _process_events(events, config, collect_events=normalized_events)
        clusters = group_events(normalized_events, config)
        elapsed = perf_counter() - start
    finally:
        os.unlink(tmp_path)
    summary = processed["summary"]
    return {
        "mode": "benchmark",
        "total_events": summary["total_events"],
        "elapsed_seconds": round(elapsed, 4),
        "events_per_second": round(summary["total_events"] / elapsed, 1),
        "unique_templates": summary["unique_templates"],
        "unique_signatures": summary["unique_signatures"],
        "unique_clusters": len(clusters),
    }


def _process_events(
    events: Iterable[RawEvent],
    config: dict[str, Any],
    collect_sample: Any = None,
    collect_events: list[Any] | None = None,
) -> dict[str, Any]:
    """Normalize and templatize events; return deterministic counters.

    ``collect_sample`` is an optional ``(normalized, template, signature) -> None``
    callback invoked once per event (used by ``--sample``). ``collect_events``
    is an optional list that receives every normalized event (used by
    ``--clusters-output`` for grouping).
    """
    signature_counts: dict[str, int] = {}
    template_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    total = 0
    parsed = 0
    malformed = 0

    for raw in events:
        total += 1
        if raw.parsed:
            parsed += 1
        else:
            malformed += 1
        normalized = normalize_event(raw, config)
        template, signature = extract_template_and_signature(normalized, config)
        if collect_sample is not None:
            collect_sample(normalized, template, signature)
        if collect_events is not None:
            collect_events.append(normalized)
        signature_counts[signature] = signature_counts.get(signature, 0) + 1
        template_counts[template] = template_counts.get(template, 0) + 1
        category_counts[normalized.category] = category_counts.get(normalized.category, 0) + 1
        severity_counts[normalized.severity] = severity_counts.get(normalized.severity, 0) + 1

    return {
        "summary": {
            "total_events": total,
            "parsed_events": parsed,
            "malformed_events": malformed,
            "unique_templates": len(template_counts),
            "unique_signatures": len(signature_counts),
        },
        "signature_counts": signature_counts,
        "template_counts": template_counts,
        "category_counts": category_counts,
        "severity_counts": severity_counts,
    }


def _stream_events(
    events: Iterable[RawEvent],
    limit: int | None,
) -> tuple[Iterable[RawEvent], int]:
    """Yield at most ``limit`` events, fully draining the source.

    Returns (bounded, skipped). Only the bounded window (at most ``limit``
    events) is materialized; the remainder of the source generator is drained
    and counted as skipped, never stored in memory. With ``limit=None`` all
    events are returned and ``skipped`` is 0.
    """
    if limit is None:
        return list(events), 0
    bounded: list[RawEvent] = []
    skipped = 0
    for raw in events:
        if len(bounded) < limit:
            bounded.append(raw)
        else:
            skipped += 1
    return bounded, skipped


def _collect_sample(
    samples: dict[str, tuple[Any, str, str, int]],
) -> Any:
    """Return a callback that records the first event per template."""

    def _cb(normalized: Any, template: str, signature: str) -> None:
        entry = samples.get(template)
        if entry is None:
            samples[template] = (normalized, template, signature, 1)
        else:
            samples[template] = (entry[0], template, entry[2], entry[3] + 1)

    return _cb


def _print_samples(
    samples: dict[str, tuple[Any, str, str, int]],
    top: bool = False,
    min_count: int = 1,
) -> None:
    """Print one representative event per template to stdout.

    Only templates with ``count >= min_count`` are shown. With ``top=True``
    blocks are sorted by count descending (ties broken by template ascending);
    otherwise first-encountered order is preserved.
    """
    entries = [entry for entry in samples.values() if entry[3] >= min_count]
    if not entries:
        print(f"No templates matched --min-count {min_count}.")
        return
    if top:
        entries.sort(key=lambda entry: (-entry[3], entry[1]))
    print("=== TEMPLATE SAMPLES ===")
    print()
    for idx, (normalized, template, signature, count) in enumerate(entries, 1):
        print(f"[{idx}] {normalized.category}")
        print(f"Signature: {signature}")
        print(f"Template: {template}")
        print(f"Count: {count}")
        fields = getattr(normalized, "fields", None) or {}
        if fields:
            print("Sample Fields:")
            for key in ("principal", "ip", "method"):
                value = fields.get(key)
                if value is not None:
                    print(f"  {key}: {value}")
        print()


def _cluster_dict(cluster: Any) -> dict[str, Any]:
    """Serialize an EventCluster (including nested NormalizedEvent fields)."""
    data = json.loads(json.dumps(cluster, default=asdict))
    for sample in data.get("sample_events", []):
        sample.pop("raw_event", None)
    return data


def _write_clusters_output(
    clusters: Any,
    clusters_output: str,
) -> None:
    """Write the EventCluster list as a pretty JSON array."""
    path = Path(clusters_output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            [_cluster_dict(c) for c in clusters],
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Smoke-test the reader -> normalizer -> template engine pipeline."
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        help="Path to the JSON config file (default: config/default.json).",
    )
    parser.add_argument(
        "--input",
        default=None,
        help="Input log file (plain text, JSONL, or .gz); '-' for stdin. "
        "Defaults to a built-in synthetic dataset.",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Where to write the JSON smoke summary (default: "
        "out/smoke_template_summary.json). Required with --sample so the "
        "samples can use stdout.",
    )
    parser.add_argument(
        "--format",
        default="auto",
        choices=["auto", "text", "jsonl"],
        help="Input format hint (default: auto).",
    )
    parser.add_argument(
        "--events-output",
        default=None,
        help="Optional path for per-event debug output (JSON Lines, privacy-safe). "
        "Use '-' for stdout. Not written unless provided.",
    )
    parser.add_argument(
        "--clusters-output",
        default=None,
        help="Optional path to write EventCluster JSON (pretty array). "
        "Triggers grouping + scoring of the processed events. Not written "
        "unless provided.",
    )
    parser.add_argument(
        "--metrics",
        action="store_true",
        help="Run grouping + scoring and print the reporter metrics dict as pretty JSON to stdout.",
    )
    parser.add_argument(
        "--report",
        default=None,
        help="Optional path to write a Markdown report. Triggers grouping + "
        "scoring. Not written unless provided.",
    )
    parser.add_argument(
        "--deterministic",
        action="store_true",
        help="Pin generated_at to 1970-01-01T00:00:00Z.",
    )
    parser.add_argument(
        "--debug-include-message",
        action="store_true",
        help="Opt in to writing raw normalized message/fields into the events "
        "output. NOT privacy-safe; do not use on production logs.",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run a synthetic throughput benchmark instead of the normal smoke "
        "run (ignores --input/--output/--events-output).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Process at most N events from the input (0 or negative is an "
        "error; ignored by --benchmark).",
    )
    parser.add_argument(
        "--sample",
        action="store_true",
        help="Print one representative event per unique template to stdout. "
        "Requires --output (the JSON summary goes to the file so stdout stays "
        "clean).",
    )
    parser.add_argument(
        "--top",
        action="store_true",
        help="With --sample, rank the sample blocks by event count descending "
        "(ties broken by template ascending). Ignored without --sample.",
    )
    parser.add_argument(
        "--min-count",
        type=int,
        default=1,
        help="With --sample, only show templates with at least N events "
        "(default: 1, i.e. all; must be >= 1).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Run the smoke pipeline; returns the process exit code."""
    args = _parse_args(argv)

    config_path = Path(args.config)
    try:
        config = validate_config(merge_with_defaults(load_config(config_path)))
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    template_mode = str(config["templates"]["mode"])

    if args.benchmark:
        if args.events_output is not None or args.debug_include_message or args.limit is not None:
            print(
                "note: --benchmark ignores --input/--output/--events-output"
                "/--debug-include-message/--limit",
                file=sys.stderr,
            )
        try:
            report = _run_benchmark(config)
        except (OSError, ValueError) as exc:
            print(f"processing error: {exc}", file=sys.stderr)
            return EXIT_PROCESSING_ERROR
        print(json.dumps(report, indent=2, sort_keys=True))
        return EXIT_OK

    if args.limit is not None and args.limit <= 0:
        print(
            f"argument error: --limit must be a positive integer, got {args.limit}",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR

    if args.min_count < 1:
        print(
            f"argument error: --min-count must be >= 1, got {args.min_count}",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR

    if (args.top or args.min_count > 1) and not args.sample:
        print(
            "warning: --top/--min-count have no effect without --sample; ignoring",
            file=sys.stderr,
        )

    if args.sample and args.output is None:
        print(
            "argument error: --sample requires --output (the JSON summary must "
            "go to a file so the samples can use stdout)",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR

    if args.input is None:
        input_source = "<built-in synthetic dataset>"
        events, skipped_events = _stream_events(_synthetic_events(args.format), args.limit)
    else:
        input_source = args.input
        if args.input != "-" and not Path(args.input).is_file():
            print(f"input error: file not found: {args.input}", file=sys.stderr)
            return EXIT_INPUT_ERROR
        events, skipped_events = _stream_events(
            read_events([args.input], format_hint=args.format), args.limit
        )

    if args.events_output is not None:
        if args.debug_include_message:
            print(
                "WARNING: --debug-include-message is enabled. Raw messages and "
                "fields will be written to events output. Do not use on "
                "production logs.",
                file=sys.stderr,
            )
        try:
            _write_events_output(
                events,
                config,
                args.events_output,
                template_mode,
                args.debug_include_message,
            )
        except Exception as exc:  # smoke script: report any processing failure
            print(f"processing error: {exc}", file=sys.stderr)
            return EXIT_PROCESSING_ERROR

    full_pipeline = any(
        flag is not None and flag is not False
        for flag in (args.clusters_output, args.metrics, args.report)
    )
    samples: dict[str, tuple[Any, str, str, int]] = {}
    normalized_events: list[Any] = []
    try:
        processed = _process_events(
            events,
            config,
            collect_sample=_collect_sample(samples) if args.sample else None,
            collect_events=normalized_events if full_pipeline else None,
        )
    except Exception as exc:  # smoke script: report any processing failure
        print(f"processing error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR
    processed["summary"]["skipped_events"] = skipped_events

    if full_pipeline:
        try:
            clusters = group_events(normalized_events, config)
            score_clusters(clusters, config)
            summary = build_pipeline_summary(
                input_files=[input_source],
                total_lines=processed["summary"]["total_events"]
                + processed["summary"]["skipped_events"],
                parsed_events=processed["summary"]["parsed_events"],
                malformed_events=processed["summary"]["malformed_events"],
                ignored_events=0,
                clusters=clusters,
                deterministic=args.deterministic,
            )
            grouped = build_grouped_output(summary, clusters, deterministic=args.deterministic)
            if args.clusters_output is not None:
                _write_clusters_output(clusters, args.clusters_output)
            if args.report is not None:
                write_markdown_report(Path(args.report), grouped)
        except Exception as exc:  # smoke script: report any processing failure
            print(f"processing error: {exc}", file=sys.stderr)
            return EXIT_PROCESSING_ERROR
        processed["summary"]["cluster_count"] = len(clusters)
        processed["summary"]["scored_clusters"] = True

    generated_at = "1970-01-01T00:00:00Z" if args.deterministic else _utc_now()
    output = {
        "generated_at": generated_at,
        "config_file": str(config_path),
        "input_source": input_source,
        "template_mode": template_mode,
        "events_output": args.events_output,
        "clusters_output": args.clusters_output,
        "report_output": args.report,
        **processed,
    }

    output_path = Path(args.output if args.output is not None else DEFAULT_OUTPUT_PATH)
    try:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(output, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        print(f"output error: {exc}", file=sys.stderr)
        return EXIT_PROCESSING_ERROR

    summary = output["summary"]
    print(
        f"wrote {output_path} ({summary['total_events']} events, "
        f"{summary['unique_templates']} unique templates)"
    )
    if args.sample:
        _print_samples(samples, top=args.top, min_count=args.min_count)
    if args.metrics:
        print(json.dumps(build_metrics_dict(grouped), indent=2, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
