"""Template extraction and deterministic signature generation.

The engine supports three modes:

- ``strict``: match explicit :class:`TemplateDefinition` regexes only; a
  non-matching message gets the stable ``unknown`` template.
- ``adaptive``: build a template by masking high-cardinality values in the
  normalized message, so repeated distinct values do not explode the template
  space.
- ``hybrid`` (default): explicit definitions first, adaptive fallback.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from .config import ALLOWED_TEMPLATE_MODES
from .masking import mask_variables
from .models import NormalizedEvent
from .templates import TEMPLATE_DEFINITIONS, TemplateDefinition
from .utils import canonical_json, sha256_text

DEFAULT_MODE = "hybrid"
#: Single source of truth for allowed modes lives in config.ALLOWED_TEMPLATE_MODES.
VALID_MODES = ALLOWED_TEMPLATE_MODES
UNKNOWN_TEMPLATE = "unknown"

# Meaningful action words that must never be lost in a template merge.
_ACTION_WORDS = frozenset(
    {
        "success",
        "failure",
        "failed",
        "denied",
        "expired",
        "revoked",
        "challenge",
        "lockout",
        "admin",
        "refresh",
    }
)


def make_signature(
    template: str,
    category: str,
    severity: str,
    service: str,
) -> str:
    """Derive a deterministic signature from a template and its context.

    The same logical template always produces the same signature; changing the
    category, severity, or service changes it.
    """
    payload = {
        "template": template,
        "category": category,
        "severity": severity,
        "service": service,
    }
    return sha256_text(canonical_json(payload))


def _tokenize(text: str) -> set[str]:
    """Split text into a set of lowercase alphanumeric tokens."""
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def should_merge_templates(
    template_a: str,
    template_b: str,
    category_a: str,
    category_b: str,
    severity_a: str,
    severity_b: str,
    threshold: float = 0.95,
    outcome_a: str | None = None,
    outcome_b: str | None = None,
) -> bool:
    """Conservative merge check for two candidate templates.

    Returns ``False`` when categories, severities, or (when available)
    outcomes differ, or when the templates differ by a meaningful action word
    (``success``, ``failure``, ``denied``, ``expired``, ...). Otherwise
    compares deterministic token similarity against ``threshold``.
    """
    if category_a != category_b:
        return False
    if severity_a != severity_b:
        return False
    if outcome_a is not None and outcome_b is not None and outcome_a != outcome_b:
        return False

    tokens_a = _tokenize(template_a)
    tokens_b = _tokenize(template_b)
    differing = (tokens_a - tokens_b) | (tokens_b - tokens_a)
    if differing & _ACTION_WORDS:
        return False

    union = tokens_a | tokens_b
    if not union:
        return True
    similarity = len(tokens_a & tokens_b) / len(union)
    return similarity >= threshold


def _mode_from_config(config: dict[str, Any] | None) -> str:
    if not config:
        return DEFAULT_MODE
    templates_section = config.get("templates")
    if not isinstance(templates_section, dict):
        return DEFAULT_MODE
    mode: str = templates_section.get("mode", DEFAULT_MODE)
    if mode not in VALID_MODES:
        raise ValueError(f"invalid template mode: {mode!r}")
    return mode


def _match_definition(
    event: NormalizedEvent,
    definitions: Sequence[TemplateDefinition],
) -> TemplateDefinition | None:
    for definition in definitions:
        if definition.pattern.search(event.message):
            return definition
    return None


def _adaptive_template(event: NormalizedEvent) -> str:
    """Stable template built by masking the normalized message."""
    return mask_variables(event.message)


class TemplateEngine:
    """Template extraction engine.

    ``mode`` is one of ``strict``, ``adaptive``, or ``hybrid`` (default).
    ``definitions`` defaults to :data:`TEMPLATE_DEFINITIONS`; order matters —
    the first matching pattern wins.
    """

    def __init__(
        self,
        definitions: Sequence[TemplateDefinition] | None = None,
        mode: str | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        """Create an engine; ``mode`` wins over ``config`` when both are given."""
        if mode is None:
            mode = _mode_from_config(config)
        if mode not in VALID_MODES:
            raise ValueError(f"invalid template mode: {mode!r}")
        self.mode = mode
        self.definitions = (
            list(definitions) if definitions is not None else list(TEMPLATE_DEFINITIONS)
        )

    def extract(self, event: NormalizedEvent) -> tuple[str, str]:
        """Return ``(template, signature)`` for ``event``."""
        template = self._template(event)
        signature = make_signature(template, event.category, event.severity, event.service)
        return template, signature

    def _template(self, event: NormalizedEvent) -> str:
        if self.mode == "strict":
            definition = _match_definition(event, self.definitions)
            return definition.template if definition else UNKNOWN_TEMPLATE
        if self.mode == "adaptive":
            return _adaptive_template(event)
        # hybrid: explicit definitions first, adaptive fallback.
        definition = _match_definition(event, self.definitions)
        if definition:
            return definition.template
        return _adaptive_template(event)


def extract_template_and_signature(
    event: NormalizedEvent,
    config: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Extract a template and its signature for ``event``.

    ``config["templates"]["mode"]`` selects the mode (default ``hybrid``).
    Returns ``(template, signature)`` where the signature is derived via
    :func:`make_signature`.
    """
    return TemplateEngine(config=config).extract(event)
