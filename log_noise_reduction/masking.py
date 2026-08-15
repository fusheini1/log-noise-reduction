"""Variable masking and redaction helpers shared by normalizer and template engine.

``mask_variables`` replaces high-cardinality values (UUIDs, emails, IPs,
numbers, tokens, JWTs, URLs, paths, timestamps, ...) with typed placeholders
so repeated log lines collapse onto stable templates. The ``redact_*`` helpers
obscure sensitive values for later sample output.
"""

from __future__ import annotations

import re

_RE_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\b")
_RE_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_RE_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_RE_IPV6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")
_RE_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RE_URL = re.compile(r"\bhttps?://[^\s\"'<>]+")
_RE_HEX = re.compile(r"\b0x[0-9a-fA-F]+\b")
_RE_HEX_RUN = re.compile(r"\b[0-9a-fA-F]{12,}\b")
_RE_BASE64 = re.compile(r"\b(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]{16,}={0,2}\b")
_RE_REQUEST_ID = re.compile(
    r"\b(?:request[-_ ]?id|req[-_ ]?id|requestid|reqid)[-=]?[A-Za-z0-9_-]{6,}\b"
)
_RE_SESSION_ID = re.compile(r"\b(?:session[-_ ]?id|sess[-_ ]?id|sessionid)[-=]?[A-Za-z0-9_-]{6,}\b")
_RE_ACCOUNT_ID = re.compile(r"\b(?:acct[-_ ]?id|account[-_ ]?id|accountid)[-=]?[A-Za-z0-9_-]{4,}\b")
_RE_DURATION = re.compile(r"\b\d+(?:\.\d+)?(?:ms|us|ns|s|m|h)\b")
_RE_ISO_TS = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_RE_TOKEN_PREFIX = re.compile(r"\b(?:token|bearer)[- ]?[A-Za-z0-9_-]{12,}\b")
_RE_LONG_TOKEN = re.compile(r"\b(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{20,}\b")
_RE_PATH = re.compile(r"\b(?:/[A-Za-z0-9._~-]+){2,}")
_RE_QUOTED = re.compile(r'"([^"\n]{4,200})"')
_RE_DOTTED_NUM = re.compile(r"\b\d+(?:\.\d+)+\b")
_RE_NUMBER = re.compile(r"\b\d+(?:\.\d+)?\b")

# Applied in order: specific shapes before generic ones, so placeholders from
# earlier rules are never re-matched by later rules.
_MASK_RULES: list[tuple[re.Pattern[str], str]] = [
    (_RE_JWT, "{jwt}"),
    (_RE_UUID, "{uuid}"),
    (_RE_EMAIL, "{email}"),
    (_RE_IPV6, "{ipv6}"),
    (_RE_IPV4, "{ip}"),
    (_RE_URL, "{url}"),
    (_RE_HEX, "{hex}"),
    (_RE_HEX_RUN, "{hex}"),
    (_RE_BASE64, "{base64}"),
    (_RE_REQUEST_ID, "{request_id}"),
    (_RE_SESSION_ID, "{session_id}"),
    (_RE_ACCOUNT_ID, "{account_id}"),
    (_RE_DURATION, "{duration}"),
    (_RE_ISO_TS, "{timestamp}"),
    (_RE_TOKEN_PREFIX, "{token}"),
    (_RE_LONG_TOKEN, "{token}"),
    (_RE_PATH, "{path}"),
    (_RE_DOTTED_NUM, "{number}"),
    (_RE_NUMBER, "{number}"),
]


def _mask_quoted(match: re.Match[str]) -> str:
    """Mask a quoted string only when it looks like data, not a stable reason."""
    content = match.group(1)
    if len(content) >= 4 and any(ch in content for ch in "0123456789@=+/"):
        return "{quoted_string}"
    return match.group(0)


def mask_variables(text: str) -> str:
    """Replace variable values in ``text`` with typed placeholders.

    Stable words (``login``, ``failed``, ``invalid_password``, ...) and short
    reason strings are preserved; UUIDs, emails, IPs, numbers, tokens, JWTs,
    URLs, paths, and quoted data strings become ``{...}`` placeholders.
    """
    masked = text
    for regex, placeholder in _MASK_RULES:
        masked = regex.sub(placeholder, masked)
    masked = _RE_QUOTED.sub(_mask_quoted, masked)
    return masked


def redact_email(value: str) -> str:
    """Redact an email address, keeping the first character and domain."""
    match = _RE_EMAIL.search(value)
    if not match:
        return value
    address = match.group(0)
    local, _, domain = address.partition("@")
    redacted = f"{local[0]}***{local[-1]}@{domain}" if len(local) > 2 else f"{local[0]}***@{domain}"
    return value.replace(address, redacted, 1)


def redact_ip(value: str) -> str:
    """Redact an IP address, zeroing the last IPv4 octet."""
    ipv4 = _RE_IPV4.search(value)
    if ipv4:
        address = ipv4.group(0)
        prefix = address.rsplit(".", 1)[0]
        return value.replace(address, f"{prefix}.0", 1)
    ipv6 = _RE_IPV6.search(value)
    if ipv6:
        return value.replace(ipv6.group(0), "****", 1)
    return value


def redact_token(value: str) -> str:
    """Redact a token, keeping a short prefix for traceability."""
    if not value:
        return value
    if len(value) <= 4:
        return "***"
    return f"{value[:4]}***"
