"""Event normalization: turn a RawEvent into a structured NormalizedEvent.

Responsible for normalizing timestamps to UTC, mapping severities and outcomes
to small controlled vocabularies, classifying events into categories, masking
variable values for stable template text, and (optionally) redacting sensitive
values for later sample output.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from typing import Any

from .config import DEFAULT_CONFIG, validate_category_classification
from .fields import extract_common_fields, extract_fields
from .masking import mask_variables, redact_email, redact_ip, redact_token
from .models import NormalizedEvent, RawEvent
from .utils import parse_timestamp, safe_string, sha256_text

__all__ = [
    "classify_category",
    "mask_variables",
    "normalize_event",
    "normalize_outcome",
    "normalize_raw_events",
    "normalize_severity",
    "redact_email",
    "redact_ip",
    "redact_token",
]

# ---------------------------------------------------------------------------
# Severity normalization
# ---------------------------------------------------------------------------

_SEVERITY_ALIASES: dict[str, tuple[str, ...]] = {
    "critical": ("critical", "crit", "fatal", "alert", "emergency", "emerg"),
    "error": ("error", "err", "exception", "fault"),
    "warning": ("warning", "warn"),
    "info": ("info", "informational", "notice", "log"),
    "debug": ("debug", "trace", "verbose", "fine", "finest"),
}


def normalize_severity(value: Any) -> str:
    """Map a severity value to the controlled vocabulary.

    Unknown values default to ``"info"``. The function never raises.
    """
    if value is None:
        return "info"
    text = safe_string(value).strip().lower()
    if not text:
        return "info"
    for canonical, aliases in _SEVERITY_ALIASES.items():
        if text == canonical or text in aliases:
            return canonical
    return "info"


# ---------------------------------------------------------------------------
# Category classification
# ---------------------------------------------------------------------------

# Built-in defaults mirror config/default.json and are derived from the
# code-side DEFAULT_CONFIG so the no-config path and the default-config path
# agree exactly.
_DEFAULT_CC: dict[str, Any] = DEFAULT_CONFIG["normalization"]["category_classification"]
_DEFAULT_PRIORITY: list[str] = list(_DEFAULT_CC["priority"])
_DEFAULT_KEYWORDS: dict[str, list[str]] = {
    category: list(keywords) for category, keywords in _DEFAULT_CC["keywords"].items()
}
_DEFAULT_SOURCES: list[str] = list(_DEFAULT_CC["keyword_sources"])
_DEFAULT_FALLBACK: str = _DEFAULT_CC["fallback_category"]


def _normalize_text(text: str) -> str:
    """Lowercase and normalize separators so keywords match across variants.

    ``"auth.login_success"`` and ``"AUTH.LOGIN SUCCESS"`` both become
    ``"auth login success"``.
    """
    return text.lower().replace("_", " ").replace(".", " ").strip()


# Compiled classification rules: one word-boundary regex per *category*
# (an alternation of all its keywords), built once per unique config section
# (and once for the built-in defaults) so per-event classification performs a
# handful of searches instead of one per keyword and never re-escapes or
# recompiles patterns.
_Rules = tuple[list[tuple[str, re.Pattern[str]]], list[str], str]

# Cache of (section, rules) keyed by the section's object identity. The fast
# path is an O(1) ``id`` lookup plus an identity check, so per-event
# classification never re-serializes or recompiles the keyword table. A
# different dict with the same content simply rebuilds its own entry.
_RULES_CACHE: dict[int, tuple[dict[str, Any], _Rules]] = {}


def _build_rules(
    keywords: dict[str, list[str]],
    priority: list[str],
    sources: list[str],
    fallback: str,
) -> _Rules:
    """Compile one alternation pattern per category, in priority order."""
    order = _effective_priority(priority, keywords)
    compiled: list[tuple[str, re.Pattern[str]]] = []
    for category in order:
        normalized = [_normalize_text(keyword) for keyword in keywords.get(category, [])]
        if not normalized:
            continue
        pattern = re.compile(rf"\b(?:{'|'.join(re.escape(k) for k in normalized)})\b")
        compiled.append((category, pattern))
    return compiled, list(sources), fallback


def _cached_rules(section: dict[str, Any] | None) -> _Rules | None:
    """Return compiled rules for a config section, or None when absent/disabled.

    Validation and pattern compilation happen once per unique section object;
    the result is cached by the section's identity.
    """
    if not section:
        return None
    cached = _RULES_CACHE.get(id(section))
    if cached is not None and cached[0] is section:
        return cached[1]
    validate_category_classification(section)
    if section.get("enabled", True) is False:
        return None
    rules = _build_rules(
        _merge_keywords(section.get("keywords")),
        section.get("priority") or _DEFAULT_PRIORITY,
        section.get("keyword_sources") or _DEFAULT_SOURCES,
        section.get("fallback_category") or _DEFAULT_FALLBACK,
    )
    _RULES_CACHE[id(section)] = (section, rules)
    return rules


def _haystack(
    message: str,
    fields: dict[str, Any] | None,
    sources: list[str],
) -> str:
    """Join the message with the configured keyword sources from ``fields``."""
    parts = [message]
    if fields:
        for source in sources:
            if source == "message":
                continue
            value = fields.get(source)
            if value is not None:
                parts.append(safe_string(value))
    return _normalize_text(" ".join(parts))


def _merge_keywords(user_keywords: dict[str, Any] | None) -> dict[str, list[str]]:
    """Merge user keywords over the built-in defaults; user entries extend."""
    merged: dict[str, list[str]] = {
        category: list(keywords) for category, keywords in _DEFAULT_KEYWORDS.items()
    }
    for category, keywords in (user_keywords or {}).items():
        base = merged.setdefault(category, [])
        for keyword in keywords:
            if keyword not in base:
                base.append(keyword)
    return merged


def _effective_priority(
    priority: list[str],
    keywords: dict[str, list[str]],
) -> list[str]:
    """Append any keyword categories missing from the priority list."""
    order = list(priority)
    for category in keywords:
        if category not in order:
            order.append(category)
    return order


_BUILTIN_RULES: _Rules = _build_rules(
    _DEFAULT_KEYWORDS, _DEFAULT_PRIORITY, _DEFAULT_SOURCES, _DEFAULT_FALLBACK
)


def _classify_compiled(message: str, fields: dict[str, Any] | None, rules: _Rules) -> str:
    """Core classification: first priority match wins, else the fallback."""
    compiled, sources, fallback = rules
    haystack = _haystack(message, fields, sources)
    for category, pattern in compiled:
        if pattern.search(haystack) is not None:
            return category
    return fallback


def _classify_builtin(message: str, fields: dict[str, Any] | None) -> str:
    """Classify with the built-in default rules (no config)."""
    return _classify_compiled(message, fields, _BUILTIN_RULES)


def classify_category(
    message: str,
    fields: dict[str, Any] | None = None,
    config: dict[str, Any] | None = None,
) -> str:
    """Classify an event into the controlled category vocabulary.

    With ``config=None`` the built-in default rules are used. Otherwise the
    ``normalization.category_classification`` section drives classification:
    ``keywords`` extend the built-in table, ``priority`` orders category
    checks, ``keyword_sources`` limits which fields are searched, and
    ``fallback_category`` is returned when nothing matches. Invalid config
    structures raise :class:`ConfigError`; classification never reads config
    from disk.
    """
    if config is None:
        return _classify_builtin(message, fields)

    section = (config.get("normalization") or {}).get("category_classification")
    rules = _cached_rules(section)
    if rules is None:
        return _classify_builtin(message, fields)
    return _classify_compiled(message, fields, rules)


# ---------------------------------------------------------------------------
# Outcome normalization
# ---------------------------------------------------------------------------

_OUTCOME_SUCCESS = ("success", "succeeded", "successful", "ok", "pass", "passed")
_OUTCOME_FAILURE = (
    "failure",
    "failed",
    "fail",
    "denied",
    "error",
    "rejected",
    "unauthorized",
    "forbidden",
    "invalid",
    "expired",
)


def _status_code(value: Any) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def normalize_outcome(
    value: Any,
    *,
    status: Any = None,
    category: str = "unknown",
) -> str:
    """Normalize an outcome to ``success`` / ``failure`` / ``unknown``."""
    text = safe_string(value).strip().lower()
    if text in _OUTCOME_SUCCESS:
        return "success"
    if text in _OUTCOME_FAILURE:
        return "failure"

    code = _status_code(status)
    if code is not None:
        if 200 <= code < 300:
            return "success"
        if code >= 400:
            return "failure"

    if category == "auth.success":
        return "success"
    if category in ("auth.failure", "system.error"):
        return "failure"
    return "unknown"


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def _build_message(raw_event: RawEvent, common: dict[str, Any]) -> str:
    message = safe_string(common.get("message"))
    if message:
        return message
    return raw_event.raw


def normalize_event(
    raw_event: RawEvent,
    config: dict[str, Any] | None = None,
) -> NormalizedEvent:
    """Convert a RawEvent into a structured NormalizedEvent.

    Malformed raw events are handled safely: they produce a NormalizedEvent
    with ``category="unknown"``, ``severity="info"``, and the raw line as the
    message instead of raising. ``config`` (when provided) drives category
    classification via ``normalization.category_classification``.
    """
    fields = extract_fields(raw_event.raw, raw_event.fields if raw_event.parsed else None)
    common = extract_common_fields(fields)

    timestamp = parse_timestamp(common.get("timestamp"))
    severity = normalize_severity(common.get("severity"))
    message = _build_message(raw_event, common)
    category = classify_category(message, common, config)
    outcome = normalize_outcome(
        common.get("outcome"),
        status=common.get("status"),
        category=category,
    )

    # Temporary signature (template only) kept for Step 3 backward
    # compatibility. The final authoritative signature comes from
    # template_engine.extract_template_and_signature / make_signature.
    template = mask_variables(message)
    signature = sha256_text(template)

    return NormalizedEvent(
        timestamp=timestamp,
        severity=severity,
        service=safe_string(common.get("service")) or "unknown",
        category=category,
        action=safe_string(common.get("action")) or "unknown",
        outcome=outcome,
        principal=safe_string(common.get("principal")) or None,
        ip=safe_string(common.get("ip")) or None,
        method=safe_string(common.get("method")) or None,
        request_id=safe_string(common.get("request_id")) or None,
        message=message,
        fields=fields,
        template=template,
        signature=signature,
        raw_event=raw_event,
    )


def normalize_raw_events(
    events: Iterable[RawEvent],
    config: dict[str, Any] | None = None,
) -> Iterator[NormalizedEvent]:
    """Transform RawEvents into NormalizedEvents.

    Thin, deterministic helper: reads no files, groups nothing, scores
    nothing, and writes nothing. ``config`` is passed through to each
    ``normalize_event`` call for config-driven classification.
    """
    for event in events:
        yield normalize_event(event, config)
