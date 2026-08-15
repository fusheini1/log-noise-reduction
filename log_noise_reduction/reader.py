"""Input reading for the log noise reduction pipeline.

Streams raw log lines from plain-text files, JSON Lines (JSONL) files,
gzip-compressed files, and standard input into :class:`RawEvent` objects.

The reader never raises on malformed input: invalid JSON lines and undecodable
bytes are captured on the event (``parsed=False`` / ``errors`` populated) so
later pipeline stages can count and report them.
"""

from __future__ import annotations

import gzip
import json
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from .models import RawEvent

STDIN_NAME = "<stdin>"

_JSONL_SUFFIXES = {".jsonl", ".ndjson"}
_TEXT_SUFFIXES = {".log", ".txt"}


def _suffix_is_jsonl(path: Path) -> bool:
    """Return True when the file extension (ignoring ``.gz``) indicates JSONL."""
    suffix = path.suffix.lower()
    if suffix == ".gz":
        suffix = path.with_suffix("").suffix.lower()
    return suffix in _JSONL_SUFFIXES


def _looks_like_json(line: str) -> bool:
    """Cheap content sniff: an object literal spanning the whole line."""
    stripped = line.strip()
    return stripped.startswith("{") and stripped.endswith("}")


def _parse_line(line: str, *, mode: str) -> tuple[bool, dict[str, Any], list[str]]:
    """Parse one line into ``(parsed, fields, errors)``.

    ``mode`` is one of ``"text"`` (never parse JSON), ``"jsonl"`` (every line
    must be JSON; failures are errors), or ``"auto"`` (attempt JSON only on
    JSON-looking lines and fall back to plain text on failure).
    """
    if mode == "text":
        return True, {}, []
    if mode == "jsonl" or _looks_like_json(line):
        try:
            data = json.loads(line)
        except json.JSONDecodeError as exc:
            if mode == "auto":
                return True, {}, []
            return False, {}, [f"invalid JSON: {exc}"]
        if isinstance(data, dict):
            return True, data, []
        # Valid JSON that is not an object: still parsed, no extractable fields.
        return True, {}, []
    return True, {}, []


def _decode(raw: bytes, encoding: str) -> tuple[str, list[str]]:
    """Decode one raw line, replacing invalid characters instead of failing."""
    try:
        return raw.decode(encoding), []
    except UnicodeDecodeError as exc:
        return raw.decode(encoding, errors="replace"), [f"decode error: {exc}"]


def _emit_line(
    text: str,
    source_file: str,
    line_number: int,
    *,
    mode: str,
    decode_errors: list[str] | None = None,
) -> RawEvent:
    """Build a RawEvent for one decoded line and parse it according to mode."""
    event = RawEvent(
        line_number=line_number,
        source_file=source_file,
        raw=text,
        errors=list(decode_errors or []),
    )
    parsed, fields, errors = _parse_line(text, mode=mode)
    event.parsed = parsed
    event.fields = fields
    event.errors.extend(errors)
    return event


def _events_from_binary_stream(
    stream: Iterator[bytes],
    source_file: str,
    *,
    mode: str,
    encoding: str,
) -> Iterator[RawEvent]:
    """Read events from a binary stream, decoding line by line."""
    line_number = 0
    for raw_line in stream:
        line_number += 1
        text, decode_errors = _decode(raw_line, encoding)
        text = text.rstrip("\r\n")
        if not text.strip():
            continue
        yield _emit_line(
            text,
            source_file,
            line_number,
            mode=mode,
            decode_errors=decode_errors,
        )


def _events_from_text_stream(
    stream: Iterator[str],
    source_file: str,
    *,
    mode: str,
) -> Iterator[RawEvent]:
    """Read events from an already-text stream (e.g. monkeypatched stdin)."""
    line_number = 0
    for line in stream:
        line_number += 1
        line = line.rstrip("\r\n")
        if not line.strip():
            continue
        yield _emit_line(line, source_file, line_number, mode=mode)


def read_events(
    inputs: list[str],
    format_hint: str = "auto",
    encoding: str = "utf-8",
) -> Iterator[RawEvent]:
    """Stream :class:`RawEvent` objects from one or more input sources.

    ``inputs`` is a list of file paths or ``"-"`` for standard input. In
    ``auto`` mode the format is inferred from the file extension (``.jsonl`` /
    ``.ndjson`` parse as JSONL, ``.log`` / ``.txt`` as text) with per-line
    content sniffing; ``.gz`` files are decompressed transparently. A
    ``format_hint`` of ``"text"`` or ``"jsonl"`` forces the format.
    """
    hint = (format_hint or "auto").lower()
    if hint not in ("auto", "text", "jsonl"):
        raise ValueError(f"unsupported format_hint: {format_hint!r}")

    for source in inputs:
        if source == "-":
            mode = hint if hint != "auto" else "auto"
            if hasattr(sys.stdin, "buffer"):
                yield from _events_from_binary_stream(
                    sys.stdin.buffer,
                    STDIN_NAME,
                    mode=mode,
                    encoding=encoding,
                )
            else:
                yield from _events_from_text_stream(sys.stdin, STDIN_NAME, mode=mode)
            continue

        path = Path(source)
        if hint == "auto":  # noqa: SIM108 - ternary would hurt readability here
            mode = "jsonl" if _suffix_is_jsonl(path) else "auto"
        else:
            mode = hint

        if path.suffix.lower() == ".gz":
            with gzip.open(path, "rb") as handle:
                yield from _events_from_binary_stream(
                    handle,
                    str(path),
                    mode=mode,
                    encoding=encoding,
                )
        else:
            with open(path, "rb") as handle:
                yield from _events_from_binary_stream(
                    handle,
                    str(path),
                    mode=mode,
                    encoding=encoding,
                )
