"""Compatibility wrapper around ``log_noise_reduction.templates``.

Re-exports the template definitions so imports written against the old
top-level location keep working. No business logic lives here.
"""

from log_noise_reduction.templates import TEMPLATE_DEFINITIONS, TemplateDefinition

__all__ = ["TEMPLATE_DEFINITIONS", "TemplateDefinition"]
