"""Deterministic shared helpers used across the pipeline."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

_UTC_SUFFIX = "+00:00"


def canonical_json(value: dict[str, Any]) -> str:
    """Serialize a dict to a stable, key-sorted JSON string."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def sha256_text(value: str) -> str:
    """Return the lowercase hex SHA-256 digest of ``value``."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def safe_string(value: object) -> str:
    """Convert an arbitrary value to a string without raising."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return canonical_json(value)
    return str(value)


def _epoch_to_utc(value: float) -> str | None:
    """Convert Unix epoch seconds to a UTC ISO 8601 string."""
    try:
        dt = datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None
    return _format_utc(dt)


def _format_utc(dt: datetime) -> str:
    """Format a datetime as UTC ISO 8601 with 'Z' suffix."""
    dt = dt.astimezone(UTC)
    return dt.isoformat(timespec="milliseconds").replace(_UTC_SUFFIX, "Z")


def parse_timestamp(value: str | float | None) -> str | None:
    """Parse a timestamp into UTC ISO 8601 format.

    Supports ISO 8601 strings (with or without timezone offsets) and
    Unix epoch seconds / milliseconds. Returns ``None`` for invalid input
    and never raises.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        # Values above 1e12 are conventionally epoch milliseconds.
        seconds = value / 1000.0 if value > 1e12 else float(value)
        return _epoch_to_utc(seconds)
    if not isinstance(value, str):
        return None

    text = value.strip()
    if not text:
        return None

    # Numeric strings are treated as epoch seconds / milliseconds.
    try:
        numeric = float(text)
    except ValueError:
        numeric = None
    if numeric is not None:
        return parse_timestamp(numeric)

    # ISO 8601 (Python >= 3.11 accepts 'Z' in fromisoformat).
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return _format_utc(dt)


def clamp_float(value: float, min_value: float, max_value: float) -> float:
    """Clamp ``value`` into the inclusive range ``[min_value, max_value]``."""
    return max(min_value, min(max_value, value))


def first_not_empty(values: list[str | None]) -> str | None:
    """Return the first non-empty string in ``values``, or ``None``."""
    for value in values:
        if value is not None and value != "":
            return value
    return None
