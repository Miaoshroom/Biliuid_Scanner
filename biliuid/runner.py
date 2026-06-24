from __future__ import annotations

import argparse
import queue
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

from .config import Config, ConfigError, load_config
from .fetcher import FetchResult, fetch_profile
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


FetchFunc = Callable[[int, float, str], FetchResult]
SleepFunc = Callable[[float], None]
ClockFunc = Callable[[], float]


@dataclass(frozen=True)
class MatchResult:
    matched: bool
    nickname_matched: bool
    level_matched: bool
    following_matched: bool
    follower_matched: bool


class GlobalRateLimiter:
    def __init__(
        self,
        max_requests_per_second: float,
        sleep_func: SleepFunc = time.sleep,
        clock_func: ClockFunc = time.monotonic,
    ) -> None:
        if max_requests_per_second <= 0:
            raise ValueError("max_requests_per_second must be positive")
        self._interval = 1.0 / max_requests_per_second
        self._sleep = sleep_func
        self._clock = clock_func
        self._lock = threading.Lock()
        self._next_request_at = 0.0

    def wait(self) -> None:
        with self._lock:
            now = self._clock()
            wait_seconds = max(0.0, self._next_request_at - now)
            scheduled_at = max(now, self._next_request_at)
            self._next_request_at = scheduled_at + self._interval

        if wait_seconds > 0:
            self._sleep(wait_seconds)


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
    fetch_func: FetchFunc = fetch_profile,
    sleep_func: SleepFunc = time.sleep,
    clock_func: ClockFunc = time.monotonic,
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
    candidates = _take_unscanned_candidate_uids(config)

    if not candidates:
        print("没有可扫描的候选 UID")
        _print_no_candidate_hint(config)
        _print_summary(0, 0, 0)
        _export_scanned_csv_if_enabled(config)
        return 0

    task_queue: queue.Queue[int] = queue.Queue()
    for uid in candidates:
        task_queue.put(uid)

    limiter = GlobalRateLimiter(
        config.max_requests_per_second,
        sleep_func=sleep_func,
        clock_func=clock_func,
    )
    worker_count = min(config.worker_threads, len(candidates))
    print(
        f"启动 {worker_count} 个 worker，"
        f"全局限速 {config.max_requests_per_second:.2f} req/s"
    )

    state = {
        "requests_made": 0,
        "completed_requests": 0,
        "matched_count": 0,
        "consecutive_failures": 0,
        "exit_code": 0,
    }
    state_lock = threading.Lock()
    write_lock = threading.Lock()
    stop_event = threading.Event()

    def worker(worker_index: int) -> None:
        while not stop_event.is_set():
            try:
                uid = task_queue.get_nowait()
            except queue.Empty:
                return

            try:
                while not stop_event.is_set():
                    limiter.wait()
                    if stop_event.is_set():
                        return

                    print(f"[W{worker_index}] 请求 UID {uid}")
                    result = fetch_func(
                        uid, config.request_timeout_seconds, config.profile_api
                    )

                    with state_lock:
                        state["requests_made"] += 1

                    if result.retryable:
                        with state_lock:
                            state["consecutive_failures"] = 0
                        retry_seconds = (
                            result.retry_after_seconds
                            if result.retry_after_seconds is not None
                            else config.retry_backoff_seconds
                        )
                        print(
                            f"平台限流：{result.reason}，"
                            f"等待 {retry_seconds:.1f} 秒后重试 UID {uid}",
                            file=sys.stderr,
                        )
                        if _sleep_or_stop(stop_event, retry_seconds, sleep_func):
                            return
                        continue

                    if result.should_stop:
                        with state_lock:
                            state["exit_code"] = 1
                        stop_event.set()
                        print(f"已停止：{result.reason}", file=sys.stderr)
                        return

                    if not result.completed:
                        with state_lock:
                            state["consecutive_failures"] += 1
                            consecutive_failures = state["consecutive_failures"]
                            if consecutive_failures >= config.max_consecutive_failures:
                                state["exit_code"] = 1
                                stop_event.set()
                        print(f"请求未完成：{result.reason}", file=sys.stderr)
                        if consecutive_failures >= config.max_consecutive_failures:
                            print(
                                f"连续失败 {consecutive_failures} 次，停止本次运行",
                                file=sys.stderr,
                            )
                        break

                    with state_lock:
                        state["completed_requests"] += 1
                        state["consecutive_failures"] = 0

                    match = _match_result(config, result)
                    record_reason = _record_reason(config, result)

                    with write_lock:
                        append_scanned_account(
                            config.scanned_db,
                            uid,
                            result.nickname,
                            result.level,
                            result.completed,
                            match.matched,
                            record_reason,
                            following=result.following,
                            follower=result.follower,
                        )

                        if match.matched and result.nickname:
                            if uid in output_uids:
                                print(f"UID {uid} 命中规则，但 CSV 中已存在，跳过重复写入")
                            else:
                                append_output_row(config.output_csv, uid, result.nickname)
                                output_uids.add(uid)
                                with state_lock:
                                    state["matched_count"] += 1
                                print(f"UID {uid} 命中规则，已写入 CSV")
                        else:
                            _print_recorded_status(config, uid, result, match)
                    break
            finally:
                task_queue.task_done()

    threads = [
        threading.Thread(target=worker, args=(index,), daemon=True)
        for index in range(1, worker_count + 1)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    _print_summary(
        state["requests_made"],
        state["completed_requests"],
        state["matched_count"],
    )
    _export_scanned_csv_if_enabled(config)
    return state["exit_code"]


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


def _sleep_or_stop(
    stop_event: threading.Event, seconds: float, sleep_func: SleepFunc
) -> bool:
    if seconds <= 0:
        return stop_event.is_set()
    if sleep_func is time.sleep:
        return stop_event.wait(seconds)
    sleep_func(seconds)
    return stop_event.is_set()


def _take_unscanned_candidate_uids(config: Config) -> list[int]:
    candidates: list[int] = []
    for uid in _iter_unscanned_candidate_uids(config):
        candidates.append(uid)
        if len(candidates) >= config.max_requests_per_run:
            break
    return candidates


def _iter_unscanned_candidate_uids(config: Config) -> Iterable[int]:
    for uid in iter_candidate_uids(config, scanned_uids=set()):
        if has_scanned_uid(config.scanned_db, uid):
            continue
        yield uid


def _match_result(config: Config, result: FetchResult) -> MatchResult:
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
    following_matched = not config.require_following_zero or result.following == 0
    follower_matched = not config.require_follower_zero or result.follower == 0
    matched = bool(
        nickname_matched
        and level_matched
        and following_matched
        and follower_matched
    )
    return MatchResult(
        matched=matched,
        nickname_matched=nickname_matched,
        level_matched=level_matched,
        following_matched=following_matched,
        follower_matched=follower_matched,
    )


def _print_recorded_status(
    config: Config, uid: int, result: FetchResult, match: MatchResult
) -> None:
    if not result.nickname:
        print(f"UID {uid} 已记录：账号不存在或没有昵称")
    elif not match.nickname_matched:
        print(f"UID {uid} 已记录：昵称未命中规则")
    elif not match.level_matched:
        print(f"UID {uid} 已记录：昵称命中但等级不是 Lv0")
    elif config.require_following_zero and result.following is None:
        print(f"UID {uid} 已记录：昵称命中但没有关注数")
    elif not match.following_matched:
        print(f"UID {uid} 已记录：昵称命中但关注数不是 0")
    elif config.require_follower_zero and result.follower is None:
        print(f"UID {uid} 已记录：昵称命中但没有粉丝数")
    elif not match.follower_matched:
        print(f"UID {uid} 已记录：昵称命中但粉丝数不是 0")
    else:
        print(f"UID {uid} 已记录：未命中输出条件")


def _record_reason(config: Config, result: FetchResult) -> str:
    missing_required = []
    if config.require_level_zero and result.level is None:
        missing_required.append("level")
    if config.require_following_zero and result.following is None:
        missing_required.append("following")
    if config.require_follower_zero and result.follower is None:
        missing_required.append("follower")
    if missing_required:
        return "ok without " + ", ".join(missing_required)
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
