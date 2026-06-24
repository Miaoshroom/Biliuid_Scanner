from __future__ import annotations

from itertools import islice
from typing import Iterable

from .config import Config


def iter_candidate_uids(config: Config, scanned_uids: set[int]) -> Iterable[int]:
    for _digit_length, lower, upper in candidate_digit_ranges(config):
        for uid in range(lower, upper + 1):
            if uid in scanned_uids:
                continue
            uid_text = str(uid)
            if config.serial_patterns and not _has_serial_pattern(
                uid_text, config.serial_patterns
            ):
                continue
            yield uid


def take_candidate_uids(
    config: Config, scanned_uids: set[int], limit: int | None = None
) -> list[int]:
    if limit is None:
        limit = config.max_requests_per_run
    return list(islice(iter_candidate_uids(config, scanned_uids), limit))


def candidate_digit_ranges(config: Config) -> list[tuple[int, int, int]]:
    ranges: list[tuple[int, int, int]] = []
    for digit_length in config.digit_lengths:
        lower = max(config.uid_start, _smallest_uid_for_length(digit_length))
        upper = min(config.uid_end, (10**digit_length) - 1)
        if lower <= upper:
            ranges.append((digit_length, lower, upper))
    return ranges


def _smallest_uid_for_length(digit_length: int) -> int:
    if digit_length == 1:
        return 1
    return 10 ** (digit_length - 1)


def _has_serial_pattern(uid_text: str, serial_patterns: tuple[str, ...]) -> bool:
    return any(pattern in uid_text for pattern in serial_patterns)
