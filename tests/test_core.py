from __future__ import annotations

import csv
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from biliuid.config import Config, ConfigError, load_config
from biliuid.fetcher import (
    CARD_API_URL,
    SPACE_INFO_API_URL,
    FetchResult,
    _extract_follower,
    _extract_following,
    _extract_level,
    fetch_profile,
)
from biliuid.runner import GlobalRateLimiter, dry_run, run_scan
from biliuid.storage import (
    append_output_row,
    append_scanned_account,
    export_scanned_csv,
    has_scanned_uid,
    iter_scanned_uids,
    migrate_scanned_uids_txt,
    read_output_uids,
)
from biliuid.suspicious import is_suspicious_nickname
from biliuid.uid_generator import take_candidate_uids


class CoreTests(unittest.TestCase):
    def test_config_loads_and_resolves_relative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            config_path.write_text(
                "\n".join(
                    [
                        "digit_lengths = [3]",
                        "uid_start = 100",
                        "uid_end = 199",
                        'serial_patterns = ["11"]',
                        "max_requests_per_run = 2",
                        'output_csv = "out.csv"',
                        "require_level_zero = true",
                        'scanned_db = "scanned.sqlite"',
                        "export_scanned_csv = true",
                        'scanned_csv = "scanned.csv"',
                        "min_suspicious_name_length = 6",
                        "max_suspicious_name_length = 20",
                        "min_alnum_ratio = 0.8",
                    ]
                ),
                encoding="utf-8",
            )

            config = load_config(config_path)

            self.assertEqual(config.digit_lengths, (3,))
            self.assertEqual(config.output_csv, (Path(tmp) / "out.csv").resolve())
            self.assertTrue(config.require_level_zero)
            self.assertEqual(
                config.scanned_db, (Path(tmp) / "scanned.sqlite").resolve()
            )
            self.assertTrue(config.export_scanned_csv)
            self.assertEqual(
                config.scanned_csv, (Path(tmp) / "scanned.csv").resolve()
            )
            self.assertEqual(config.min_suspicious_name_length, 6)
            self.assertEqual(config.max_suspicious_name_length, 20)
            self.assertEqual(config.profile_api, "space_info")
            self.assertEqual(config.worker_threads, 3)
            self.assertEqual(config.max_requests_per_second, 1.5)
            self.assertEqual(config.retry_backoff_seconds, 60.0)
            self.assertFalse(config.require_following_zero)
            self.assertFalse(config.require_follower_zero)

    def test_config_rejects_removed_delay_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.toml"
            config_path.write_text(
                "\n".join(
                    [
                        "digit_lengths = [3]",
                        "uid_start = 100",
                        "uid_end = 199",
                        'serial_patterns = ["11"]',
                        "max_requests_per_run = 2",
                        "min_delay_seconds = 0",
                    ]
                ),
                encoding="utf-8",
            )

            with self.assertRaisesRegex(
                ConfigError, "Unsupported config key\\(s\\): min_delay_seconds"
            ):
                load_config(config_path)

    def test_candidate_generation_uses_filters_and_skips_scanned(self) -> None:
        config = self._config(
            digit_lengths=(3,),
            uid_start=100,
            uid_end=199,
            serial_patterns=("11",),
            max_requests_per_run=3,
        )

        candidates = take_candidate_uids(config, scanned_uids={110, 111})

        self.assertEqual(candidates, [112, 113, 114])

    def test_fetch_result_can_store_level(self) -> None:
        result = FetchResult(
            uid=123,
            completed=True,
            should_stop=False,
            nickname="a9X8q7",
            level=0,
            following=0,
            follower=0,
            reason="ok",
        )

        self.assertEqual(result.level, 0)
        self.assertEqual(result.following, 0)
        self.assertEqual(result.follower, 0)

    def test_extract_level_checks_multiple_payload_shapes(self) -> None:
        payloads = [
            {"data": {"card": {"level_info": {"current_level": 0}}}},
            {"data": {"level_info": {"current_level": "1"}}},
            {"data": {"card": {"level": 2}}},
            {"data": {"level": 3}},
        ]

        self.assertEqual([_extract_level(payload) for payload in payloads], [0, 1, 2, 3])
        self.assertIsNone(_extract_level({"data": {"card": {}}}))

    def test_space_info_payload_extracts_profile_fields(self) -> None:
        payload = {
            "data": {
                "name": "a9X8q7",
                "level": 0,
                "following": 0,
                "follower": 0,
            }
        }

        self.assertEqual(_extract_level(payload), 0)
        self.assertEqual(_extract_following(payload), 0)
        self.assertEqual(_extract_follower(payload), 0)

    def test_card_api_mode_still_fetches_profile(self) -> None:
        response = _FakeResponse(
            {
                "code": 0,
                "data": {
                    "card": {
                        "name": "a9X8q7",
                        "level_info": {"current_level": 0},
                        "attention": 2,
                        "fans": 3,
                    }
                },
            }
        )

        with patch("biliuid.fetcher.requests.get", return_value=response) as get:
            result = fetch_profile(123, 5.0, "card")

        self.assertEqual(result.nickname, "a9X8q7")
        self.assertEqual(result.level, 0)
        self.assertEqual(result.following, 2)
        self.assertEqual(result.follower, 3)
        self.assertEqual(get.call_args.args[0], CARD_API_URL)
        self.assertEqual(get.call_args.kwargs["params"], {"mid": 123})

    def test_space_info_api_mode_uses_space_info_endpoint(self) -> None:
        response = _FakeResponse(
            {
                "code": 0,
                "data": {
                    "name": "a9X8q7",
                    "level": 0,
                    "following": 1,
                    "follower": 2,
                },
            }
        )

        with patch("biliuid.fetcher.requests.get", return_value=response) as get:
            result = fetch_profile(456, 5.0, "space_info")

        self.assertEqual(result.nickname, "a9X8q7")
        self.assertEqual(result.level, 0)
        self.assertEqual(result.following, 1)
        self.assertEqual(result.follower, 2)
        self.assertEqual(get.call_args.args[0], SPACE_INFO_API_URL)

    def test_rate_limited_api_code_is_retryable(self) -> None:
        response = _FakeResponse({"code": -352, "message": "请求过于频繁，请稍后再试"})

        with patch("biliuid.fetcher.requests.get", return_value=response):
            result = fetch_profile(456, 5.0, "space_info")

        self.assertFalse(result.completed)
        self.assertFalse(result.should_stop)
        self.assertTrue(result.retryable)
        self.assertIn("请求过于频繁", result.reason)

    def test_illegal_access_api_code_is_retryable(self) -> None:
        response = _FakeResponse({"code": -403, "message": "非法访问"})

        with patch("biliuid.fetcher.requests.get", return_value=response):
            result = fetch_profile(456, 5.0, "space_info")

        self.assertFalse(result.completed)
        self.assertFalse(result.should_stop)
        self.assertTrue(result.retryable)
        self.assertIn("非法访问", result.reason)

    def test_suspicious_nickname_rules(self) -> None:
        self.assertTrue(is_suspicious_nickname("a9x8q7z6m5n4", 6, 20, 0.8))
        self.assertTrue(is_suspicious_nickname("Q7xP2zA9", 6, 20, 0.8))
        self.assertFalse(is_suspicious_nickname("测试用户abc123", 6, 20, 0.8))
        self.assertFalse(is_suspicious_nickname("hello_world", 6, 20, 0.8))
        self.assertFalse(is_suspicious_nickname("BiliUser2026", 6, 20, 0.8))
        self.assertFalse(
            is_suspicious_nickname("a9x8q7z6m5n4p3r2t1v0w9", 6, 20, 0.8)
        )

    def test_storage_writes_checks_and_deduplicates_scanned_accounts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "scanned.sqlite"

            append_scanned_account(
                db_path,
                123,
                "a9x8q7",
                0,
                True,
                True,
                "ok",
                following=1,
                follower=2,
            )
            append_scanned_account(
                db_path,
                123,
                "b8y7p6",
                0,
                True,
                True,
                "ok",
                following=0,
                follower=0,
            )

            self.assertTrue(has_scanned_uid(db_path, 123))
            self.assertFalse(has_scanned_uid(db_path, 456))
            self.assertEqual(list(iter_scanned_uids(db_path)), [123])
            self.assertEqual(self._count_scanned_rows(db_path), 1)
            self.assertEqual(self._read_profile_counts(db_path, 123), (0, 0))

    def test_migrate_scanned_uids_txt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            txt_path = Path(tmp) / "scanned_uids.txt"
            db_path = Path(tmp) / "scanned.sqlite"
            txt_path.write_text("123\nbad\n456\n123\n", encoding="utf-8")

            migrated = migrate_scanned_uids_txt(txt_path, db_path)

            self.assertEqual(migrated, 2)
            self.assertEqual(list(iter_scanned_uids(db_path)), [123, 456])

    def test_export_scanned_csv_has_readable_columns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "scanned.sqlite"
            csv_path = Path(tmp) / "scanned.csv"

            append_scanned_account(
                db_path,
                123,
                "a9x8q7",
                0,
                True,
                True,
                "ok",
                following=0,
                follower=0,
            )
            export_scanned_csv(db_path, csv_path)

            with csv_path.open("r", encoding="utf-8-sig", newline="") as file:
                reader = csv.DictReader(file)
                self.assertEqual(
                    reader.fieldnames,
                    [
                        "uid",
                        "nickname",
                        "level",
                        "following",
                        "follower",
                        "matched",
                        "reason",
                        "scanned_at",
                    ],
                )
                row = next(reader)

            self.assertEqual(row["uid"], "123")
            self.assertEqual(row["nickname"], "a9x8q7")
            self.assertEqual(row["level"], "0")
            self.assertEqual(row["following"], "0")
            self.assertEqual(row["follower"], "0")
            self.assertEqual(row["matched"], "1")
            self.assertEqual(row["reason"], "ok")

    def test_storage_reads_output_uids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output.csv"

            append_output_row(output, 123, "a9x8q7")

            self.assertEqual(read_output_uids(output), {123})

    def test_run_scan_requires_lv0_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(
                digit_lengths=(3,),
                uid_start=110,
                uid_end=119,
                serial_patterns=(),
                max_requests_per_run=2,
                output_csv=Path(tmp) / "output.csv",
                scanned_db=Path(tmp) / "scanned.sqlite",
                scanned_csv=Path(tmp) / "scanned.csv",
                require_level_zero=True,
                worker_threads=1,
            )
            requested: list[int] = []

            def fake_fetch(uid: int, timeout: float, api_mode: str) -> FetchResult:
                requested.append(uid)
                return FetchResult(
                    uid=uid,
                    completed=True,
                    should_stop=False,
                    nickname="a9x8q7z6",
                    level=0 if uid == 111 else 1,
                    following=0,
                    follower=0,
                    reason="ok",
                )

            result = run_scan(config, fetch_func=fake_fetch, sleep_func=lambda _: None)

            self.assertEqual(result, 0)
            self.assertEqual(requested, [110, 111])
            self.assertEqual(list(iter_scanned_uids(config.scanned_db)), [110, 111])
            self.assertEqual(read_output_uids(config.output_csv), {111})

    def test_run_scan_outputs_suspicious_nickname_when_lv0_not_required(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(
                digit_lengths=(3,),
                uid_start=110,
                uid_end=119,
                serial_patterns=(),
                max_requests_per_run=1,
                output_csv=Path(tmp) / "output.csv",
                scanned_db=Path(tmp) / "scanned.sqlite",
                scanned_csv=Path(tmp) / "scanned.csv",
                require_level_zero=False,
                worker_threads=1,
            )

            def fake_fetch(uid: int, timeout: float, api_mode: str) -> FetchResult:
                return FetchResult(
                    uid=uid,
                    completed=True,
                    should_stop=False,
                    nickname="a9x8q7z6",
                    level=1,
                    following=1,
                    follower=1,
                    reason="ok",
                )

            result = run_scan(config, fetch_func=fake_fetch, sleep_func=lambda _: None)

            self.assertEqual(result, 0)
            self.assertEqual(read_output_uids(config.output_csv), {110})

    def test_run_scan_requires_following_zero_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(
                digit_lengths=(3,),
                uid_start=110,
                uid_end=110,
                serial_patterns=(),
                max_requests_per_run=1,
                output_csv=Path(tmp) / "output.csv",
                scanned_db=Path(tmp) / "scanned.sqlite",
                scanned_csv=Path(tmp) / "scanned.csv",
                require_level_zero=True,
                require_following_zero=True,
                worker_threads=1,
            )

            def fake_fetch(uid: int, timeout: float, api_mode: str) -> FetchResult:
                return FetchResult(
                    uid=uid,
                    completed=True,
                    should_stop=False,
                    nickname="a9x8q7z6",
                    level=0,
                    following=1,
                    follower=0,
                    reason="ok",
                )

            result = run_scan(config, fetch_func=fake_fetch, sleep_func=lambda _: None)

            self.assertEqual(result, 0)
            self.assertEqual(read_output_uids(config.output_csv), set())
            self.assertEqual(list(iter_scanned_uids(config.scanned_db)), [110])

    def test_run_scan_requires_follower_zero_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(
                digit_lengths=(3,),
                uid_start=110,
                uid_end=110,
                serial_patterns=(),
                max_requests_per_run=1,
                output_csv=Path(tmp) / "output.csv",
                scanned_db=Path(tmp) / "scanned.sqlite",
                scanned_csv=Path(tmp) / "scanned.csv",
                require_level_zero=True,
                require_follower_zero=True,
                worker_threads=1,
            )

            def fake_fetch(uid: int, timeout: float, api_mode: str) -> FetchResult:
                return FetchResult(
                    uid=uid,
                    completed=True,
                    should_stop=False,
                    nickname="a9x8q7z6",
                    level=0,
                    following=0,
                    follower=1,
                    reason="ok",
                )

            result = run_scan(config, fetch_func=fake_fetch, sleep_func=lambda _: None)

            self.assertEqual(result, 0)
            self.assertEqual(read_output_uids(config.output_csv), set())
            self.assertEqual(list(iter_scanned_uids(config.scanned_db)), [110])

    def test_small_concurrent_scan_does_not_duplicate_uids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(
                digit_lengths=(3,),
                uid_start=110,
                uid_end=113,
                serial_patterns=(),
                max_requests_per_run=4,
                output_csv=Path(tmp) / "output.csv",
                scanned_db=Path(tmp) / "scanned.sqlite",
                scanned_csv=Path(tmp) / "scanned.csv",
                worker_threads=4,
            )
            requested: list[int] = []

            def fake_fetch(uid: int, timeout: float, api_mode: str) -> FetchResult:
                requested.append(uid)
                return FetchResult(
                    uid=uid,
                    completed=True,
                    should_stop=False,
                    nickname=f"a9x8q7z{uid % 10}",
                    level=0,
                    following=0,
                    follower=0,
                    reason="ok",
                )

            result = run_scan(config, fetch_func=fake_fetch, sleep_func=lambda _: None)

            self.assertEqual(result, 0)
            self.assertEqual(len(requested), 4)
            self.assertEqual(len(set(requested)), 4)
            self.assertEqual(self._count_scanned_rows(config.scanned_db), 4)

    def test_run_scan_retries_rate_limited_uid_until_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(
                digit_lengths=(3,),
                uid_start=110,
                uid_end=110,
                serial_patterns=(),
                max_requests_per_run=1,
                output_csv=Path(tmp) / "output.csv",
                scanned_db=Path(tmp) / "scanned.sqlite",
                scanned_csv=Path(tmp) / "scanned.csv",
                worker_threads=1,
                retry_backoff_seconds=5.0,
            )
            requested: list[int] = []
            now = [100.0]
            sleeps: list[float] = []

            def sleep(seconds: float) -> None:
                sleeps.append(round(seconds, 3))
                now[0] += seconds

            def fake_fetch(uid: int, timeout: float, api_mode: str) -> FetchResult:
                requested.append(uid)
                if len(requested) == 1:
                    return FetchResult(
                        uid=uid,
                        completed=False,
                        should_stop=False,
                        retryable=True,
                        reason="请求过于频繁，请稍后再试",
                    )
                return FetchResult(
                    uid=uid,
                    completed=True,
                    should_stop=False,
                    nickname="a9x8q7z6",
                    level=0,
                    following=0,
                    follower=0,
                    reason="ok",
                )

            result = run_scan(
                config,
                fetch_func=fake_fetch,
                sleep_func=sleep,
                clock_func=lambda: now[0],
            )

            self.assertEqual(result, 0)
            self.assertEqual(requested, [110, 110])
            self.assertEqual(sleeps, [5.0])
            self.assertEqual(list(iter_scanned_uids(config.scanned_db)), [110])
            self.assertEqual(read_output_uids(config.output_csv), {110})

    def test_dry_run_does_not_write_database_or_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            config = self._config(
                digit_lengths=(3,),
                uid_start=110,
                uid_end=112,
                serial_patterns=(),
                max_requests_per_run=2,
                output_csv=Path(tmp) / "output.csv",
                scanned_db=Path(tmp) / "scanned.sqlite",
                scanned_csv=Path(tmp) / "scanned.csv",
            )

            with redirect_stdout(StringIO()):
                result = dry_run(config)

            self.assertEqual(result, 0)
            self.assertFalse(config.scanned_db.exists())
            self.assertFalse(config.output_csv.exists())
            self.assertFalse(config.scanned_csv.exists())

    def test_global_rate_limiter_spaces_requests(self) -> None:
        now = [100.0]
        sleeps: list[float] = []

        def sleep(seconds: float) -> None:
            sleeps.append(round(seconds, 3))
            now[0] += seconds

        limiter = GlobalRateLimiter(
            max_requests_per_second=2.0,
            sleep_func=sleep,
            clock_func=lambda: now[0],
        )

        limiter.wait()
        limiter.wait()
        limiter.wait()

        self.assertEqual(sleeps, [0.5, 0.5])

    def _config(self, **overrides) -> Config:
        values = {
            "digit_lengths": (7, 8),
            "uid_start": 1000000,
            "uid_end": 99999999,
            "serial_patterns": ("555", "888", "666"),
            "max_requests_per_run": 100,
            "output_csv": Path("output.csv"),
            "require_level_zero": True,
            "scanned_db": Path("scanned.sqlite"),
            "export_scanned_csv": True,
            "scanned_csv": Path("scanned.csv"),
            "min_suspicious_name_length": 6,
            "max_suspicious_name_length": 20,
            "min_alnum_ratio": 0.8,
            "profile_api": "space_info",
            "worker_threads": 3,
            "max_requests_per_second": 1.5,
            "retry_backoff_seconds": 60.0,
            "require_following_zero": False,
            "require_follower_zero": False,
            "request_timeout_seconds": 10.0,
            "max_consecutive_failures": 3,
        }
        values.update(overrides)
        return Config(**values)

    def _count_scanned_rows(self, db_path: Path) -> int:
        with sqlite3.connect(db_path) as connection:
            row = connection.execute("SELECT COUNT(*) FROM scanned_accounts").fetchone()
        return int(row[0])

    def _read_profile_counts(self, db_path: Path, uid: int) -> tuple[int | None, int | None]:
        with sqlite3.connect(db_path) as connection:
            row = connection.execute(
                """
                SELECT following, follower
                FROM scanned_accounts
                WHERE uid = ?
                """,
                (uid,),
            ).fetchone()
        return row


class _FakeResponse:
    status_code = 200

    def __init__(self, payload: dict) -> None:
        self._payload = payload
        self.text = str(payload)

    def json(self) -> dict:
        return self._payload


if __name__ == "__main__":
    unittest.main()
