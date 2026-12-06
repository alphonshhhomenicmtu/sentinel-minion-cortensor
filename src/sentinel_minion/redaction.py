from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

_REDACTED = "[REDACTED]"
_SENSITIVE_KEY_RE = re.compile(
    r"(api[_-]?key|token|secret|password|authorization)",
    flags=re.IGNORECASE,
)
_OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_-]{16,}\b")
_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat|hf)_[A-Za-z0-9_]{10,}\b|\bxox[a-z]-[A-Za-z0-9-]{10,}\b",
    flags=re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{10,}")
# `Authorization: Basic <base64>` / `Digest ...`. Anchored on the header name so prose
# such as "basic arithmetic" is never touched.
_AUTH_SCHEME_RE = re.compile(
    r"(?i)(?P<prefix>(?<![A-Za-z0-9])authorization[\"']?\s*[:=]\s*[\"']?(?:basic|digest)\s+)[^\s\"',;}\]]+"
)
# Credential keys, including compound snake/kebab-case names such as db_password,
# access_token, client_secret, or AWS_SECRET_ACCESS_KEY. A plain `\btoken\b` misses
# those because `_` is a word character.
_CREDENTIAL_KEY = (
    r"(?<![A-Za-z0-9])(?:[A-Za-z0-9]{1,32}[_-]){0,6}"
    r"(?:api[_-]?key|token|secret|password|passwd)"
    r"(?:[_-][A-Za-z0-9]{1,32}){0,6}(?![A-Za-z0-9])"
)
# Quoted values may contain spaces, so a single no-whitespace regex cannot close the quote.
_CREDENTIAL_ASSIGN_RE = re.compile(
    rf"(?i)(?P<kq>[\"']?)(?P<key>{_CREDENTIAL_KEY})(?P=kq)\s*[:=]\s*"
)
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PROMPT_DELIM_RE = re.compile(r"<\|([^|>]{1,40})\|>")


def sanitize_untrusted_text(text: str) -> tuple[str, int]:
    """Strip ANSI/control characters and neutralize prompt-injection delimiter tokens."""
    value = text or ""
    if not value:
        return value, 0

    changes = 0
    value, count = _ANSI_ESCAPE_RE.subn("", value)
    changes += count
    value, count = _CONTROL_CHAR_RE.subn("", value)
    changes += count
    value, count = _PROMPT_DELIM_RE.subn(r"[|\1|]", value)
    changes += count
    return value, changes


def redact_sensitive_text(text: str) -> tuple[str, int]:
    """Deterministically redact secrets from free-form or JSON-serialized text."""
    value = text or ""
    if not value:
        return value, 0

    redacted_total = 0
    value, count = _OPENAI_KEY_RE.subn(_REDACTED, value)
    redacted_total += count
    value, count = _TOKEN_PREFIX_RE.subn(_REDACTED, value)
    redacted_total += count
    value, count = _BEARER_TOKEN_RE.subn("Bearer " + _REDACTED, value)
    redacted_total += count
    value, count = _AUTH_SCHEME_RE.subn(lambda m: m.group("prefix") + _REDACTED, value)
    redacted_total += count
    value, count = _redact_credential_assignments(value)
    redacted_total += count
    return value, redacted_total


def _redact_credential_assignments(value: str) -> tuple[str, int]:
    pieces: list[str] = []
    count = 0
    pos = 0
    for match in _CREDENTIAL_ASSIGN_RE.finditer(value):
        if match.start() < pos:
            continue
        start = match.end()
        if start > len(value):
            break
        if start == len(value):
            continue
        quote = value[start]
        if quote in "\"'":
            end = start + 1
            while end < len(value):
                if value[end] == "\\":
                    end += 2
                    continue
                if value[end] == quote:
                    break
                end += 1
            if end >= len(value) or value[end] != quote or end == start + 1:
                continue
            pieces.append(value[pos : start + 1])
            pieces.append(_REDACTED)
            pos = end
            count += 1
            continue
        end = start
        while end < len(value) and value[end] not in " \t\r\n,;}]":
            end += 1
        if end == start:
            continue
        pieces.append(value[pos:start])
        pieces.append(_REDACTED)
        pos = end
        count += 1
    pieces.append(value[pos:])
    return "".join(pieces), count


def redact_mapping(payload: Mapping[str, Any]) -> tuple[dict[str, Any], int]:
    """Recursively redact sensitive keys and values inside nested mappings."""
    redacted_total = 0
    redacted: dict[str, Any] = {}
    for key, value in payload.items():
        safe_value, count = _redact_value(value, key_hint=str(key))
        redacted_total += count
        redacted[str(key)] = safe_value
    return redacted, redacted_total


def _redact_value(value: Any, *, key_hint: str) -> tuple[Any, int]:
    if isinstance(value, str):
        if _SENSITIVE_KEY_RE.search(key_hint):
            return (_REDACTED, 1) if value else (value, 0)
        return redact_sensitive_text(value)

    if isinstance(value, Mapping):
        return redact_mapping(value)

    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        redacted_items: list[Any] = []
        redacted_total = 0
        for item in value:
            safe_item, count = _redact_value(item, key_hint=key_hint)
            redacted_total += count
            redacted_items.append(safe_item)
        return redacted_items, redacted_total

    if (value is None or isinstance(value, (int, float))) and _SENSITIVE_KEY_RE.search(key_hint):
        return _REDACTED, 1

    return value, 0
