"""Deterministic PII and secret entity detectors with checksum validation."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

# Verhoeff tables for 12-digit Indian Aadhaar validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def is_valid_verhoeff(value: str) -> bool:
    """Validate a numeric string using the Verhoeff checksum (used by Aadhaar)."""
    digits = re.sub(r"\D", "", value)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def is_valid_luhn(value: str) -> bool:
    """Validate a payment card number using the Luhn algorithm."""
    digits = re.sub(r"\D", "", value)
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


@dataclass(frozen=True, slots=True)
class EntityMatch:
    """A single detected sensitive entity span."""

    entity_type: str
    value: str
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class DetectorRule:
    """Regex rule paired with an optional post-match validator."""

    entity_type: str
    pattern: re.Pattern[str]
    validator: Callable[[str], bool] | None = None


_UPI_HANDLES = (
    "okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|"
    "waaxis|wahdfcbank|waicici|wasbi|jupiteraxis|fbl|kotak|barodampay|"
    "sbi|icici|hdfcbank|axisbank|indus|pnb|boi|cnrb"
)

DEFAULT_RULES: tuple[DetectorRule, ...] = (
    DetectorRule(
        "AWS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    DetectorRule(
        "OPENAI_KEY",
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    DetectorRule(
        "GITHUB_TOKEN",
        re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"),
    ),
    DetectorRule(
        "PAN",
        re.compile(r"\b[A-Z]{3}[ABCFGHLJPTF][A-Z][0-9]{4}[A-Z]\b"),
    ),
    DetectorRule(
        "AADHAAR",
        re.compile(r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b"),
        validator=is_valid_verhoeff,
    ),
    DetectorRule(
        "SSN",
        re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    DetectorRule(
        "CARD",
        re.compile(r"\b(?:\d[ -]?){13,19}\b"),
        validator=is_valid_luhn,
    ),
    DetectorRule(
        "UPI",
        re.compile(rf"\b[A-Za-z0-9._-]{{2,}}@(?:{_UPI_HANDLES})\b", re.IGNORECASE),
    ),
    DetectorRule(
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    DetectorRule(
        "PHONE",
        re.compile(r"(?:\+91[\s-]?\d{10}\b|\+[1-9]\d{0,2}[\s-]?\d{6,12}\b|(?<!\d)[6-9]\d{9}(?!\d))"),
    ),
)


def detect_entities(
    text: str,
    *,
    strict_checksum: bool = True,
    rules: tuple[DetectorRule, ...] = DEFAULT_RULES,
) -> list[EntityMatch]:
    """Detect non-overlapping PII and secret entities in text, sorted by start offset."""
    if not text:
        return []

    candidates: list[tuple[int, int, int, str, str]] = []
    for priority, rule in enumerate(rules):
        for match in rule.pattern.finditer(text):
            raw = match.group(0)
            if strict_checksum and rule.validator is not None and not rule.validator(raw):
                continue
            candidates.append(
                (match.start(), -(match.end() - match.start()), priority, rule.entity_type, raw)
            )

    # Prefer earliest start, longest match, then rule priority
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    selected: list[EntityMatch] = []
    last_end = 0
    for start, neg_len, _priority, entity_type, raw in candidates:
        end = start - neg_len
        if start < last_end:
            continue
        selected.append(EntityMatch(entity_type=entity_type, value=raw, start=start, end=end))
        last_end = end

    return selected
