"""Template definitions for the template extraction engine.

A :class:`TemplateDefinition` pairs a matching regex with a canonical template
string that uses typed placeholders (``{email}``, ``{ip}``, ``{uuid}``, ...).
Definitions are ordered: the first pattern that matches a normalized message
wins, so more specific patterns (e.g. MFA failure) precede their broader
siblings (e.g. any MFA message).
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class TemplateDefinition:
    """A named template definition with a matching pattern."""

    name: str
    category: str
    severity_hint: str
    pattern: re.Pattern[str]
    template: str


TEMPLATE_DEFINITIONS: tuple[TemplateDefinition, ...] = (
    TemplateDefinition(
        name="auth.mfa.failure",
        category="auth.mfa",
        severity_hint="error",
        pattern=re.compile(
            r"\bmfa\b.{0,60}?\b(?:fail\w*|denied|invalid|reject\w*|wrong)\b",
            re.IGNORECASE,
        ),
        template="auth.mfa failure user={email} reason={reason} request_id={uuid}",
    ),
    TemplateDefinition(
        name="auth.mfa.challenge",
        category="auth.mfa",
        severity_hint="warning",
        pattern=re.compile(r"\bmfa\b", re.IGNORECASE),
        template="auth.mfa challenge user={email} method={method} request_id={uuid}",
    ),
    TemplateDefinition(
        name="auth.token.refresh",
        category="auth.token",
        severity_hint="info",
        pattern=re.compile(
            r"\b(?:token\b.{0,40}?\brefresh\b|\brefresh\b.{0,40}?\btoken\b)",
            re.IGNORECASE,
        ),
        template="auth.token refresh service_account={email} request_id={uuid}",
    ),
    TemplateDefinition(
        name="auth.login.failure",
        category="auth.failure",
        severity_hint="error",
        pattern=re.compile(
            r"\blogin\b.{0,80}?\b(?:fail\w*|denied)\b",
            re.IGNORECASE,
        ),
        template="auth.login failure user={email} ip={ip} reason={reason} request_id={uuid}",
    ),
    TemplateDefinition(
        name="auth.login.success",
        category="auth.success",
        severity_hint="info",
        pattern=re.compile(
            r"\blogin\b.{0,80}?\bsuccess\w*\b",
            re.IGNORECASE,
        ),
        template="auth.login success user={email} ip={ip} method={method} request_id={uuid}",
    ),
    TemplateDefinition(
        name="auth.admin.login",
        category="auth.admin",
        severity_hint="info",
        pattern=re.compile(
            r"\badmin\b.{0,80}?\blogin\b",
            re.IGNORECASE,
        ),
        template="auth.admin.login user={email} ip={ip} request_id={uuid}",
    ),
    TemplateDefinition(
        name="system.health.check",
        category="system.health",
        severity_hint="info",
        pattern=re.compile(
            r"\b(?:health|healthz|heartbeat)\b",
            re.IGNORECASE,
        ),
        template="system.health check status={status}",
    ),
)
