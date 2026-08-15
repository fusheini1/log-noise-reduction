"""Production command-line interface for the log noise reduction pipeline.

Wires the full pipeline together via :mod:`log_noise_reduction.pipeline`.
Argument parsing lives here; orchestration lives in ``pipeline.run_pipeline``.

Exit codes:
    0 = success
    1 = input error
    2 = configuration error
    3 = processing error
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from . import __version__
from .pipeline import run_pipeline

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "default.json"

VALID_FORMATS = ("auto", "text", "jsonl")
VALID_TEMPLATE_MODES = ("strict", "adaptive", "hybrid")
VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")


def build_parser() -> argparse.ArgumentParser:
    """Construct the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="log-noise-reduction",
        description=(
            "Reduce log noise: read, normalize, template, group, score, and report on log events."
        ),
    )
    parser.add_argument(
        "--input",
        action="append",
        nargs="+",
        metavar="PATH",
        help="Input log file (plain text, .jsonl/.ndjson, or .gz). Repeatable; "
        "use '-' for stdin. Defaults to stdin when omitted.",
    )
    parser.add_argument(
        "--output",
        required=True,
        metavar="PATH",
        help="Path to write the grouped events JSON output.",
    )
    parser.add_argument(
        "--config",
        default=str(DEFAULT_CONFIG_PATH),
        metavar="PATH",
        help=f"Path to the JSON config file (default: {DEFAULT_CONFIG_PATH}).",
    )
    parser.add_argument(
        "--format",
        choices=VALID_FORMATS,
        default="auto",
        help="Input format override (default: auto).",
    )
    parser.add_argument(
        "--report",
        default=None,
        metavar="PATH",
        help="Optional path to write a Markdown report.",
    )
    parser.add_argument(
        "--metrics",
        default=None,
        metavar="PATH",
        help="Optional path to write the metrics dictionary as JSON.",
    )
    parser.add_argument(
        "--malformed-output",
        default=None,
        metavar="PATH",
        help="Optional path to write malformed/unparsed lines as JSON Lines.",
    )
    parser.add_argument(
        "--min-cluster-size",
        type=int,
        default=1,
        metavar="N",
        help="Clusters below this size are still included but tagged 'rare' (default: 1).",
    )
    parser.add_argument(
        "--time-window",
        type=int,
        default=300,
        metavar="SECONDS",
        help="Temporal grouping window in seconds (accepted for compatibility; "
        "not yet implemented).",
    )
    parser.add_argument(
        "--template-mode",
        choices=VALID_TEMPLATE_MODES,
        default=None,
        help="Override the template mode from the config (strict, adaptive, hybrid).",
    )
    parser.add_argument(
        "--deterministic",
        action="store_true",
        help="Make output stable for tests: pins generated_at to "
        "1970-01-01T00:00:00Z and keeps sorting deterministic.",
    )
    parser.add_argument(
        "--log-level",
        choices=VALID_LOG_LEVELS,
        default="INFO",
        help="Logging verbosity (default: INFO).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _configure_logging(level: str) -> None:
    """Point the pipeline logger at stderr with the requested level.

    Replaces any existing handlers so repeated ``main()`` calls in tests do
    not stack duplicate handlers.
    """
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("log_noise_reduction.pipeline")
    logger.handlers[:] = [handler]
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False


def main(argv: list[str] | None = None) -> int:
    """Entry point for the console script; returns the process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.log_level)
    return run_pipeline(args)


if __name__ == "__main__":
    raise SystemExit(main())
