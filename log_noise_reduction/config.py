"""Configuration loading, validation, and default merging.

Configuration is JSON only. Missing sections are filled with safe defaults,
and invalid configuration raises :class:`ConfigError`.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

#: The canonical set of top-level configuration sections.
DEFAULT_CONFIG: dict[str, Any] = {
    "input": {},
    "normalization": {
        "category_classification": {
            "enabled": True,
            "fallback_category": "unknown",
            "priority": [
                "auth.mfa",
                "auth.token",
                "auth.session",
                "auth.account_change",
                "system.health",
                "auth.failure",
                "auth.admin",
                "auth.success",
                "system.error",
            ],
            "keywords": {
                "auth.mfa": [
                    "mfa",
                    "multi factor",
                    "two factor",
                    "2fa",
                    "otp",
                    "authenticator",
                    "mfa required",
                    "mfa challenge",
                ],
                "auth.token": [
                    "token",
                    "jwt",
                    "oauth",
                    "bearer",
                    "expired token",
                    "token refresh",
                    "refresh token",
                    "token rotated",
                ],
                "auth.session": [
                    "session started",
                    "session ended",
                    "session expired",
                    "session timeout",
                    "session created",
                    "session destroyed",
                ],
                "auth.account_change": [
                    "password change",
                    "password reset",
                    "password changed",
                    "account created",
                    "account deleted",
                    "account update",
                    "account locked",
                    "account unlocked",
                    "user created",
                    "user deleted",
                    "email changed",
                    "profile updated",
                    "role changed",
                ],
                "system.health": [
                    "health",
                    "healthz",
                    "heartbeat",
                    "liveness",
                    "readiness",
                    "uptime",
                    "status check",
                    "status=ok",
                ],
                "auth.failure": [
                    "failure",
                    "failed",
                    "denied",
                    "invalid password",
                    "access denied",
                    "unauthorized",
                    "forbidden",
                    "invalid credentials",
                    "authentication failed",
                    "login failed",
                    "rejected",
                    "auth failed",
                ],
                "auth.admin": [
                    "admin",
                    "administrator",
                    "sudo",
                    "privilege",
                    "role granted",
                    "privilege escalation",
                ],
                "auth.success": [
                    "login success",
                    "auth login success",
                    "authentication success",
                    "login succeeded",
                    "logged in",
                    "signed in",
                    "sign in",
                    "authenticated",
                    "success",
                ],
                "system.error": [
                    "exception",
                    "stack trace",
                    "segfault",
                    "out of memory",
                    "panic",
                    "crash",
                    "unhandled",
                    "internal server error",
                    "server error",
                    "null pointer",
                    "timeout",
                ],
            },
            "keyword_sources": [
                "message",
                "event_type",
                "action",
                "outcome",
                "method",
                "reason",
                "status",
                "service",
            ],
        }
    },
    "templates": {
        "mode": "hybrid",
        "similarity_threshold": 0.95,
    },
    "grouping": {
        "keys": ["signature", "category", "severity", "service"],
        "include_outcome": True,
        "max_samples_per_cluster": 3,
        "max_field_summary_values": 5,
    },
    "scoring": {
        "suppress_threshold": 0.8,
        "review_threshold": 0.4,
        "alert_threshold": 0.2,
        "high_count_threshold": 10,
        "distinct_user_threshold": 5,
        "distinct_ip_threshold": 3,
    },
    "redaction": {},
    "output": {
        "indent": 2,
        "sort_keys": True,
        "include_samples": True,
        "max_samples_per_cluster": 3,
    },
}


class ConfigError(Exception):
    """Raised when a configuration file is invalid or cannot be loaded."""


def load_config(path: Path) -> dict[str, Any]:
    """Load a JSON configuration file from ``path``.

    Raises:
        ConfigError: if the file does not exist or contains invalid JSON,
            or if the top-level value is not a JSON object.
    """
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise ConfigError(f"Configuration file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in configuration file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(
            f"Configuration file {path} must contain a JSON object, got {type(data).__name__}"
        )
    return data


def validate_category_classification(section: Any) -> None:
    """Validate the ``normalization.category_classification`` section.

    Raises:
        ConfigError: if any part of the section has an invalid shape.
    """
    prefix = "normalization.category_classification"
    if not isinstance(section, dict):
        raise ConfigError(f"{prefix} must be a JSON object, got {type(section).__name__}")
    if "enabled" in section and not isinstance(section["enabled"], bool):
        raise ConfigError(f"{prefix}.enabled must be a boolean")
    if "fallback_category" in section and not isinstance(section["fallback_category"], str):
        raise ConfigError(f"{prefix}.fallback_category must be a string")
    if "priority" in section and (
        not isinstance(section["priority"], list)
        or not all(isinstance(item, str) for item in section["priority"])
    ):
        raise ConfigError(f"{prefix}.priority must be a list of strings")
    if "keyword_sources" in section and (
        not isinstance(section["keyword_sources"], list)
        or not all(isinstance(item, str) for item in section["keyword_sources"])
    ):
        raise ConfigError(f"{prefix}.keyword_sources must be a list of strings")
    if "keywords" in section:
        keywords = section["keywords"]
        if not isinstance(keywords, dict):
            raise ConfigError(f"{prefix}.keywords must be a JSON object")
        for category, keyword_list in keywords.items():
            if (
                not isinstance(category, str)
                or not isinstance(keyword_list, list)
                or not all(isinstance(keyword, str) for keyword in keyword_list)
            ):
                raise ConfigError(f"{prefix}.keywords[{category!r}] must be a list of strings")


#: Template engine modes allowed by config validation (single source of
#: truth; also mirrored by config/schema.json and template_engine.VALID_MODES).
ALLOWED_TEMPLATE_MODES = ("strict", "adaptive", "hybrid")


def _validate_templates(section: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize the ``templates`` section.

    Fills a missing ``mode`` (default ``hybrid``) and ``similarity_threshold``
    (default ``0.95``). Unknown keys are preserved. Raises :class:`ConfigError`
    on invalid values; invalid config never silently falls back.
    """
    result: dict[str, Any] = {}

    mode = section.get("mode", "hybrid")
    if not isinstance(mode, str):
        raise ConfigError("templates.mode must be a string")
    normalized = mode.strip().lower()
    if normalized not in ALLOWED_TEMPLATE_MODES:
        raise ConfigError(
            f"templates.mode must be one of {', '.join(ALLOWED_TEMPLATE_MODES)}; got {mode!r}"
        )
    result["mode"] = normalized

    threshold = section.get("similarity_threshold", 0.95)
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ConfigError("templates.similarity_threshold must be a number")
    value = float(threshold)
    if not 0.0 <= value <= 1.0:
        raise ConfigError("templates.similarity_threshold must be between 0.0 and 1.0")
    result["similarity_threshold"] = value

    for key, value_ in section.items():
        if key not in result:
            result[key] = copy.deepcopy(value_)
    return result


SCORING_THRESHOLD_KEYS = ("suppress_threshold", "review_threshold", "alert_threshold")
SCORING_COUNT_KEYS = ("high_count_threshold", "distinct_user_threshold", "distinct_ip_threshold")


def validate_output(section: Any) -> None:
    """Validate the ``output`` section.

    ``indent`` and ``max_samples_per_cluster`` must be positive integers;
    ``sort_keys`` and ``include_samples`` must be booleans.

    Raises:
        ConfigError: if any part of the section has an invalid shape.
    """
    prefix = "output"
    if not isinstance(section, dict):
        raise ConfigError(f"{prefix} must be a JSON object, got {type(section).__name__}")
    if "indent" in section:
        value = section["indent"]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ConfigError(f"{prefix}.indent must be a positive integer")
    if "max_samples_per_cluster" in section:
        value = section["max_samples_per_cluster"]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ConfigError(f"{prefix}.max_samples_per_cluster must be a positive integer")
    for key in ("sort_keys", "include_samples"):
        if key in section and not isinstance(section[key], bool):
            raise ConfigError(f"{prefix}.{key} must be a boolean")


def validate_scoring(section: Any) -> None:
    """Validate the ``scoring`` section.

    Thresholds must be numbers in ``[0.0, 1.0]``; count thresholds must be
    positive integers.

    Raises:
        ConfigError: if any part of the section has an invalid shape.
    """
    prefix = "scoring"
    if not isinstance(section, dict):
        raise ConfigError(f"{prefix} must be a JSON object, got {type(section).__name__}")
    for key in SCORING_THRESHOLD_KEYS:
        if key in section:
            value = section[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ConfigError(f"{prefix}.{key} must be a number")
            number = float(value)
            if not 0.0 <= number <= 1.0:
                raise ConfigError(f"{prefix}.{key} must be between 0.0 and 1.0")
    for key in SCORING_COUNT_KEYS:
        if key in section:
            value = section[key]
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ConfigError(f"{prefix}.{key} must be a positive integer")


def validate_grouping(section: Any) -> None:
    """Validate the ``grouping`` section.

    Raises:
        ConfigError: if any part of the section has an invalid shape.
    """
    prefix = "grouping"
    if not isinstance(section, dict):
        raise ConfigError(f"{prefix} must be a JSON object, got {type(section).__name__}")
    if "keys" in section and (
        not isinstance(section["keys"], list)
        or not all(isinstance(item, str) for item in section["keys"])
    ):
        raise ConfigError(f"{prefix}.keys must be a list of strings")
    if "include_outcome" in section and not isinstance(section["include_outcome"], bool):
        raise ConfigError(f"{prefix}.include_outcome must be a boolean")
    if "max_samples_per_cluster" in section:
        value = section["max_samples_per_cluster"]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ConfigError(f"{prefix}.max_samples_per_cluster must be a positive integer")
    if "max_field_summary_values" in section:
        value = section["max_field_summary_values"]
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ConfigError(f"{prefix}.max_field_summary_values must be a positive integer")


def validate_config(config: dict[str, Any]) -> dict[str, Any]:
    """Validate a parsed configuration, filling missing keys with defaults.

    Raises:
        ConfigError: if ``config`` is not a mapping, a known top-level
            section is not a JSON object, or the category classification
            section is malformed.
    """
    if not isinstance(config, dict):
        raise ConfigError(f"Configuration must be a JSON object, got {type(config).__name__}")
    validated: dict[str, Any] = dict(config)
    for key, default in DEFAULT_CONFIG.items():
        if key not in validated:
            validated[key] = copy.deepcopy(default)
        elif not isinstance(validated[key], dict):
            raise ConfigError(
                f"Configuration section '{key}' must be a JSON object, "
                f"got {type(validated[key]).__name__}"
            )
    normalization = validated.get("normalization")
    if isinstance(normalization, dict):
        category_classification = normalization.get("category_classification")
        if category_classification is not None:
            validate_category_classification(category_classification)
    templates = validated.get("templates")
    if isinstance(templates, dict):
        validated["templates"] = _validate_templates(templates)
    grouping = validated.get("grouping")
    if grouping is not None:
        validate_grouping(grouping)
    scoring = validated.get("scoring")
    if scoring is not None:
        validate_scoring(scoring)
    output = validated.get("output")
    if output is not None:
        validate_output(output)
    return validated


def merge_with_defaults(user_config: dict[str, Any]) -> dict[str, Any]:
    """Merge a user configuration over the safe defaults.

    Unknown top-level keys are preserved; recognized sections are merged
    one level deep so missing sub-keys fall back to defaults.
    """
    merged: dict[str, Any] = {}
    for key, default in DEFAULT_CONFIG.items():
        user_value = user_config.get(key)
        if isinstance(default, dict) and isinstance(user_value, dict):
            merged[key] = {**copy.deepcopy(default), **copy.deepcopy(user_value)}
        elif user_value is None:
            merged[key] = copy.deepcopy(default)
        else:
            merged[key] = copy.deepcopy(user_value)
    for key, value in user_config.items():
        if key not in merged:
            merged[key] = copy.deepcopy(value)
    return merged
