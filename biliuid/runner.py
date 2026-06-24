from __future__ import annotations

import argparse
import random
import sys
import time
from collections.abc import Callable, Iterable
from itertools import chain
from pathlib import Path

from .config import Config, ConfigError, load_config
from .fetcher import FetchResult, fetch_nickname
from .storage import (
    append_output_row,
    append_scanned_account,
    export_scanned_csv,
    has_scanned_uid,
    init_scanned_db,
    iter_scanned_uids,
    migrate_scanned_uids_txt,
    read_output_uids,
)
from .suspicious import is_suspicious_nickname
from .uid_generator import candidate_digit_ranges, iter_candidate_uids, take_candidate_uids


FetchFunc = Callable[[int, float], FetchResult]
SleepFunc = Callable[[float], None]


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        return dry_run(config)
    return run_scan(config)


def dry_run(config: Config) -> int:
    scanned_uids = set(iter_scanned_uids(config.scanned_db))
    candidates = take_candidate_uids(
        config, scanned_uids, limit=config.max_requests_per_run
    )
    print(f"dry-run：本次将扫描 {len(candidates)} 个 UID")
    if not candidates:
        _print_no_candidate_hint(config)
    for uid in candidates:
        print(uid)
    return 0


def run_scan(
    config: Config,
    fetch_func: FetchFunc = fetch_nickname,
    sleep_func: SleepFunc = time.sleep,
) -> int:
    db_existed = config.scanned_db.exists()
    init_scanned_db(config.scanned_db)
    if not db_existed:
        migrated_count = migrate_scanned_uids_txt(
            _legacy_scanned_uids_path(config.scanned_db),
            config.scanned_db,
        )
        if migrated_count:
            print(f"已迁移旧扫描记录 {migrated_count} 条")

    output_uids = read_output_uids(config.output_csv)
    requests_made = 0
    completed_requests = 0
    matched_count = 0
    consecutive_failures = 0
    candidate_iter = _iter_unscanned_candidate_uids(config)
    first_uid = next(candidate_iter, None)

    if first_uid is None:
        print("没有可扫描的候选 UID")
        _print_no_candidate_hint(config)
        _print_summary(requests_made, completed_requests, matched_count)
        _export_scanned_csv_if_enabled(config)
        return 0

    for uid in chain((first_uid,), candidate_iter):
        if requests_made >= config.max_requests_per_run:
            break

        if requests_made > 0:
            delay = random.uniform(config.min_delay_seconds, config.max_delay_seconds)
            print(f"等待 {delay:.2f} 秒后继续")
            sleep_func(delay)

        print(f"请求 UID {uid}")
        result = fetch_func(uid, config.request_timeout_seconds)
        requests_made += 1

        if result.should_stop:
            print(f"已停止：{result.reason}", file=sys.stderr)
            _print_summary(requests_made, completed_requests, matched_count)
            _export_scanned_csv_if_enabled(config)
            return 1

        if not result.completed:
            consecutive_failures += 1
            print(f"请求未完成：{result.reason}", file=sys.stderr)
            if consecutive_failures >= config.max_consecutive_failures:
                print(
                    f"连续失败 {consecutive_failures} 次，停止本次运行",
                    file=sys.stderr,
                )
                _print_summary(requests_made, completed_requests, matched_count)
                _export_scanned_csv_if_enabled(config)
                return 1
            continue

        completed_requests += 1
        consecutive_failures = 0

        nickname_matched = bool(
            result.nickname
            and is_suspicious_nickname(
                result.nickname,
                min_length=config.min_suspicious_name_length,
                max_length=config.max_suspicious_name_length,
                min_alnum_ratio=config.min_alnum_ratio,
            )
        )
        level_matched = not config.require_level_zero or result.level == 0
        matched = bool(nickname_matched and level_matched)
        record_reason = _record_reason(config, result)

        append_scanned_account(
            config.scanned_db,
            uid,
            result.nickname,
            result.level,
            result.completed,
            matched,
            record_reason,
        )

        if matched and result.nickname:
            if uid in output_uids:
                print(f"UID {uid} 命中规则，但 CSV 中已存在，跳过重复写入")
            else:
                append_output_row(config.output_csv, uid, result.nickname)
                output_uids.add(uid)
                matched_count += 1
                print(f"UID {uid} 命中规则，已写入 CSV")
        elif not result.nickname:
            print(f"UID {uid} 已记录：账号不存在或没有昵称")
        elif not nickname_matched:
            print(f"UID {uid} 已记录：昵称未命中规则")
        elif config.require_level_zero and result.level != 0:
            print(f"UID {uid} 已记录：昵称命中但等级不是 Lv0")
        else:
            print(f"UID {uid} 已记录：未命中输出条件")

    _print_summary(requests_made, completed_requests, matched_count)
    _export_scanned_csv_if_enabled(config)
    return 0


def _print_summary(requests_made: int, completed_requests: int, matched_count: int) -> None:
    print(
        "完成："
        f"本次请求 {requests_made} 个 UID，"
        f"成功完成 {completed_requests} 个，"
        f"新增命中 {matched_count} 个"
    )


def _print_no_candidate_hint(config: Config) -> None:
    ranges = candidate_digit_ranges(config)
    if ranges:
        range_text = "；".join(
            f"{digit_length} 位：{lower}-{upper}"
            for digit_length, lower, upper in ranges
        )
    else:
        range_text = "无交集"
    patterns = ", ".join(config.serial_patterns) if config.serial_patterns else "未启用"
    print(f"位数和范围交叉后的实际扫描区间：{range_text}")
    print(f"连号过滤：{patterns}")
    print(f"扫描数据库：{config.scanned_db}")
    print("可以先运行 dry-run 查看候选 UID，或调整 digit_lengths、uid_start、uid_end、serial_patterns。")


def _iter_unscanned_candidate_uids(config: Config) -> Iterable[int]:
    for uid in iter_candidate_uids(config, scanned_uids=set()):
        if has_scanned_uid(config.scanned_db, uid):
            continue
        yield uid


def _record_reason(config: Config, result: FetchResult) -> str:
    if config.require_level_zero and result.level is None:
        return "ok without level"
    return result.reason


def _export_scanned_csv_if_enabled(config: Config) -> None:
    if config.export_scanned_csv:
        export_scanned_csv(config.scanned_db, config.scanned_csv)


def _legacy_scanned_uids_path(scanned_db: Path) -> Path:
    return scanned_db.parent / "scanned_uids.txt"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="Low-frequency Bilibili UID scanner.",
    )
    parser.add_argument(
        "--config",
        default="config.toml",
        help="Path to config.toml. Default: config.toml",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show the UID list for this run without network or writes.",
    )
    return parser
