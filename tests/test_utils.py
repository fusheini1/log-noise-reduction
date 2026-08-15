"""Tests for the shared utility helpers."""

from log_noise_reduction.utils import (
    canonical_json,
    clamp_float,
    first_not_empty,
    parse_timestamp,
    safe_string,
    sha256_text,
)


def test_canonical_json_stable() -> None:
    first = canonical_json({"b": 1, "a": 2})
    second = canonical_json({"a": 2, "b": 1})
    assert first == second
    assert first == '{"a":2,"b":1}'


def test_sha256_text_stable() -> None:
    digest = sha256_text("hello")
    assert digest == sha256_text("hello")
    assert digest == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"


def test_safe_string() -> None:
    assert safe_string(None) == ""
    assert safe_string("x") == "x"
    assert safe_string(42) == "42"
    assert safe_string({"a": 1}) == '{"a":1}'


def test_clamp_float() -> None:
    assert clamp_float(5.0, 0.0, 10.0) == 5.0
    assert clamp_float(-1.0, 0.0, 10.0) == 0.0
    assert clamp_float(11.0, 0.0, 10.0) == 10.0


def test_first_not_empty() -> None:
    assert first_not_empty(["", None, "x", "y"]) == "x"
    assert first_not_empty([None, "", ""]) is None


def test_parse_timestamp_iso_utc() -> None:
    assert parse_timestamp("2024-01-15T10:30:00Z") == "2024-01-15T10:30:00.000Z"


def test_parse_timestamp_iso_with_offset_normalizes_to_utc() -> None:
    assert parse_timestamp("2024-01-15T10:30:00+02:00") == "2024-01-15T08:30:00.000Z"
    assert parse_timestamp("2024-01-15T10:30:00-05:00") == "2024-01-15T15:30:00.000Z"


def test_parse_timestamp_naive_assumed_utc() -> None:
    assert parse_timestamp("2024-01-15T10:30:00") == "2024-01-15T10:30:00.000Z"


def test_parse_timestamp_epoch_seconds() -> None:
    assert parse_timestamp(1705314600) == "2024-01-15T10:30:00.000Z"


def test_parse_timestamp_epoch_milliseconds() -> None:
    assert parse_timestamp(1705314600000) == "2024-01-15T10:30:00.000Z"


def test_parse_timestamp_numeric_strings() -> None:
    assert parse_timestamp("1705314600") == "2024-01-15T10:30:00.000Z"
    assert parse_timestamp("1705314600000") == "2024-01-15T10:30:00.000Z"


def test_parse_timestamp_invalid_values() -> None:
    assert parse_timestamp(None) is None
    assert parse_timestamp("not a timestamp") is None
    assert parse_timestamp("") is None
    assert parse_timestamp(True) is None
