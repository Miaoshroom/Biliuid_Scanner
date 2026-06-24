from __future__ import annotations

from collections import Counter
import math
import re


ASCII_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
CJK_RE = re.compile(r"[\u3400-\u9fff]")
CONSONANT_RUN_RE = re.compile(r"[bcdfghjklmnpqrstvwxyz]{5,}")
READABLE_FRAGMENTS = (
    "admin",
    "anime",
    "bili",
    "channel",
    "game",
    "hello",
    "life",
    "love",
    "miku",
    "music",
    "name",
    "official",
    "test",
    "user",
    "video",
    "world",
)


def is_suspicious_nickname(
    nickname: str,
    min_length: int,
    max_length: int,
    min_alnum_ratio: float,
) -> bool:
    name = nickname.strip()
    if len(name) < min_length or len(name) > max_length:
        return False
    if has_cjk(name):
        return False

    compact = "".join(ASCII_ALNUM_RE.findall(name))
    if not compact:
        return False
    if len(compact) / len(name) < min_alnum_ratio:
        return False
    if not any(char.isalpha() for char in compact):
        return False

    lower = compact.lower()
    has_lower = any(char.islower() for char in compact)
    has_upper = any(char.isupper() for char in compact)
    letters = [char for char in lower if char.isalpha()]
    digits = [char for char in lower if char.isdigit()]
    digit_ratio = len(digits) / len(compact)
    unique_ratio = len(set(lower)) / len(lower)
    entropy = shannon_entropy(lower)
    vowel_ratio = _vowel_ratio(letters)
    consonant_run = CONSONANT_RUN_RE.search(lower) is not None
    letter_digit_switches = _letter_digit_switches(compact)

    score = 0
    if digit_ratio >= 0.25:
        score += 1
    if has_lower and has_upper:
        score += 1
    if letter_digit_switches >= 2:
        score += 1
    if entropy >= 3.0 and unique_ratio >= 0.45:
        score += 1
    if unique_ratio >= 0.65 and len(set(lower)) >= 5:
        score += 1
    if consonant_run:
        score += 1
    if len(letters) >= 6 and (vowel_ratio < 0.2 or vowel_ratio > 0.75):
        score += 1
    if _has_readable_fragment(lower):
        score -= 2

    return score >= 3


def has_cjk(text: str) -> bool:
    return CJK_RE.search(text) is not None


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _vowel_ratio(letters: list[str]) -> float:
    if not letters:
        return 0.0
    vowels = sum(char in "aeiou" for char in letters)
    return vowels / len(letters)


def _has_readable_fragment(text: str) -> bool:
    return any(fragment in text for fragment in READABLE_FRAGMENTS)


def _letter_digit_switches(text: str) -> int:
    switches = 0
    previous_kind: str | None = None
    for char in text:
        if char.isalpha():
            kind = "letter"
        elif char.isdigit():
            kind = "digit"
        else:
            continue
        if previous_kind is not None and previous_kind != kind:
            switches += 1
        previous_kind = kind
    return switches
