"""Field extraction from raw log lines and structured JSON events.

Provides helpers to pull ``key=value`` pairs out of free text, flatten nested
JSON objects into dot-notation fields, resolve common field-name aliases
(``user`` -> ``principal``, ``callerIp`` -> ``ip``, ...), and dig common fields
out of GCP-style nested payloads.
"""

from __future__ import annotations

import re
from typing import Any

# Alias -> canonical field name. Order inside each list is the lookup priority.
_FIELD_ALIASES: dict[str, list[str]] = {
    "principal": ["principal", "user", "principalEmail"],
    "ip": ["ip", "callerIp", "source_ip"],
    "request_id": ["request_id", "requestId"],
    "event_type": ["event_type", "eventType"],
    "timestamp": ["timestamp", "time", "eventTime", "event_timestamp"],
    "severity": ["severity", "level", "loglevel"],
    "service": ["service", "serviceName"],
    "action": ["action", "methodName"],
    "outcome": ["outcome", "result"],
    "method": ["method", "httpMethod", "requestMethod"],
    "reason": ["reason", "failureReason", "statusMessage"],
    "status": ["status", "statusCode", "httpStatus"],
    "message": ["message", "msg", "logMessage", "textPayload"],
}

_KEY_VALUE_RE = re.compile(r"""([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|(\S+))""")

# Leading positional tokens for plain-text lines of the form:
#   [TIMESTAMP] [SEVERITY] [SERVICE] message with key=value pairs
# The timestamp may be ISO 8601 (with or without offset / milliseconds) or a
# bare Unix epoch; the severity is one of the supported tokens, matched
# case-insensitively and required to be a whole word. The service tag is
# syslog-style: ``[name]`` (bracketed) or ``name:`` (colon-terminated single
# or dotted word). Plain words without brackets or a trailing colon are never
# consumed — they stay part of the message body.
_ISO_TIMESTAMP = r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?"
_EPOCH_TIMESTAMP = r"\d{10}(?:\.\d+)?"
_SEVERITY_TOKEN = (
    r"(?:emerg|alert|crit(?:ical)?|fatal|error|warn(?:ing)?|notice|"
    r"info(?:rmational)?|debug)"
)
_SERVICE_NAME = r"[a-zA-Z0-9_.-]+"
_LEADING_TOKENS_RE = re.compile(
    rf"^(?:(?P<timestamp>{_ISO_TIMESTAMP}|{_EPOCH_TIMESTAMP})\s*)?"
    rf"(?:(?P<severity>{_SEVERITY_TOKEN})\b(?=\s|$))?\s*"
    rf"(?:"
    rf"\[(?P<service_bracket>{_SERVICE_NAME})\]\s*"
    rf"|(?!(?:{_SEVERITY_TOKEN})\b)(?P<service_colon>{_SERVICE_NAME}):\s*"
    rf")?",
    re.IGNORECASE,
)

_MISSING = object()


def parse_leading_tokens(text: str) -> tuple[str | None, str | None, str | None]:
    """Extract optional leading ``(timestamp, severity, service)`` tokens.

    Matches the common plain-text log shape ``[TIMESTAMP] [SEVERITY]
    [SERVICE] message ...``. The timestamp may be ISO 8601 or Unix epoch; the
    severity must be a supported token followed by whitespace or end-of-line;
    the service tag is either ``[name]`` or ``name:`` and must sit after the
    timestamp/severity but before the message. Lines that do not start with
    any of these tokens (JSON, custom formats, bare messages) yield
    ``(None, None, None)`` and are processed exactly as before.
    """
    match = _LEADING_TOKENS_RE.match(text)
    if match is None:
        return None, None, None
    timestamp = match.group("timestamp")
    severity = match.group("severity")
    service = match.group("service_bracket") or match.group("service_colon")
    return timestamp, severity, service


def _camel_to_snake(name: str) -> str:
    """Convert a camelCase name to snake_case (``callerIp`` -> ``caller_ip``)."""
    return re.sub(r"(?<!^)(?=[A-Z])", "_", name).lower()


def normalize_field_name(name: str) -> str:
    """Map an alias to its canonical name, snake_casing everything else."""
    name = name.strip()
    for canonical, aliases in _FIELD_ALIASES.items():
        if name in aliases:
            return canonical
    return _camel_to_snake(name)


def parse_key_value(text: str) -> dict[str, str]:
    """Extract ``key=value`` pairs from a plain-text line.

    Values may be double-quoted, single-quoted, or bare tokens. Repeated keys
    keep the last value seen.
    """
    fields: dict[str, str] = {}
    for match in _KEY_VALUE_RE.finditer(text):
        key = match.group(1)
        value = match.group(2) or match.group(3) or match.group(4) or ""
        fields[key] = value
    return fields


def flatten_json(data: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten nested JSON objects into dot-notation keys.

    ``{"a": {"b": 1}, "c": [1, 2]}`` becomes ``{"a.b": 1, "c": [1, 2]}``.
    Lists are kept as-is.
    """
    flat: dict[str, Any] = {}
    for key, value in data.items():
        full = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            flat.update(flatten_json(value, full))
        else:
            flat[full] = value
    return flat


def _first_present(fields: dict[str, Any], names: list[str]) -> Any:
    """Return the first non-``None`` value for ``names`` in ``fields``.

    Checks exact keys first, then dotted keys whose final segment matches a
    name (GCP style: ``protoPayload.authenticationInfo.principalEmail``).
    """
    for name in names:
        if name in fields and fields[name] is not None:
            return fields[name]
    for key, value in fields.items():
        if value is None:
            continue
        if key.rsplit(".", 1)[-1] in names:
            return value
    return _MISSING


def extract_common_fields(fields: dict[str, Any]) -> dict[str, Any]:
    """Pull canonical fields out of a (possibly flattened) field dict.

    Resolves aliases and dotted GCP-style keys to the canonical names used by
    the normalizer (``principal``, ``ip``, ``request_id``, ``severity``, ...).
    """
    common: dict[str, Any] = {}
    for canonical, aliases in _FIELD_ALIASES.items():
        value = _first_present(fields, aliases)
        if value is not _MISSING:
            common[canonical] = value
    return common


def extract_fields(
    raw_text: str,
    parsed_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Extract a field dict from a raw line and optional parsed JSON.

    Combines leading positional ``timestamp``/``severity``/``service`` tokens
    with ``key=value`` parsing of the raw text (aliases normalized) and
    flattened JSON fields. Precedence: key=value overrides leading tokens, and
    parsed JSON fields override both.
    """
    merged: dict[str, Any] = {}
    timestamp, severity, service = parse_leading_tokens(raw_text)
    if timestamp is not None:
        merged["timestamp"] = timestamp
    if severity is not None:
        merged["severity"] = severity
    if service is not None:
        merged["service"] = service
    for key, value in parse_key_value(raw_text).items():
        merged[normalize_field_name(key)] = value
    if parsed_fields:
        merged.update(flatten_json(parsed_fields))
    return merged
