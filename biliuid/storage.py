from __future__ import annotations

import csv
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path


OUTPUT_FIELDS = ("uid", "nickname")
SCANNED_EXPORT_FIELDS = (
    "uid",
    "nickname",
    "level",
    "following",
    "follower",
    "matched",
    "reason",
    "scanned_at",
)


def init_scanned_db(path: Path) -> None:
    _ensure_parent(path)
    with _connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scanned_accounts (
                uid INTEGER PRIMARY KEY,
                nickname TEXT,
                level INTEGER,
                following INTEGER,
                follower INTEGER,
                completed INTEGER NOT NULL,
                matched INTEGER NOT NULL DEFAULT 0,
                reason TEXT,
                scanned_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scanned_accounts_matched
            ON scanned_accounts(matched)
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_scanned_accounts_level
            ON scanned_accounts(level)
            """
        )
        _ensure_column(connection, "following", "INTEGER")
        _ensure_column(connection, "follower", "INTEGER")


def has_scanned_uid(db_path: Path, uid: int) -> bool:
    init_scanned_db(db_path)
    with _connect(db_path) as connection:
        row = connection.execute(
            "SELECT 1 FROM scanned_accounts WHERE uid = ? LIMIT 1",
            (uid,),
        ).fetchone()
    return row is not None


def append_scanned_account(
    db_path: Path,
    uid: int,
    nickname: str | None,
    level: int | None,
    completed: bool,
    matched: bool,
    reason: str,
    following: int | None = None,
    follower: int | None = None,
) -> None:
    init_scanned_db(db_path)
    scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with _connect(db_path) as connection:
        connection.execute(
            """
            INSERT INTO scanned_accounts (
                uid, nickname, level, following, follower,
                completed, matched, reason, scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(uid) DO UPDATE SET
                nickname = excluded.nickname,
                level = excluded.level,
                following = excluded.following,
                follower = excluded.follower,
                completed = excluded.completed,
                matched = excluded.matched,
                reason = excluded.reason,
                scanned_at = excluded.scanned_at
            """,
            (
                uid,
                nickname,
                level,
                following,
                follower,
                int(completed),
                int(matched),
                reason,
                scanned_at,
            ),
        )


def iter_scanned_uids(db_path: Path) -> Iterable[int]:
    if not db_path.exists():
        return
    with _connect(db_path) as connection:
        if not _table_exists(connection, "scanned_accounts"):
            return
        cursor = connection.execute("SELECT uid FROM scanned_accounts ORDER BY uid")
        for row in cursor:
            yield int(row["uid"])


def read_output_uids(path: Path) -> set[int]:
    if not path.exists() or path.stat().st_size == 0:
        return set()
    uids: set[int] = set()
    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        for row in reader:
            uid_text = (row.get("uid") or "").strip()
            if uid_text.isdigit():
                uids.add(int(uid_text))
    return uids


def append_output_row(path: Path, uid: int, nickname: str) -> None:
    _ensure_parent(path)
    is_new_file = not path.exists() or path.stat().st_size == 0
    if is_new_file:
        with path.open("w", encoding="utf-8-sig", newline="") as file:
            writer = csv.DictWriter(file, fieldnames=OUTPUT_FIELDS)
            writer.writeheader()
            writer.writerow({"uid": uid, "nickname": nickname})
        return

    with path.open("a", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=OUTPUT_FIELDS)
        writer.writerow({"uid": uid, "nickname": nickname})


def export_scanned_csv(db_path: Path, csv_path: Path) -> None:
    init_scanned_db(db_path)
    _ensure_parent(csv_path)
    with _connect(db_path) as connection, csv_path.open(
        "w", encoding="utf-8-sig", newline=""
    ) as file:
        writer = csv.DictWriter(file, fieldnames=SCANNED_EXPORT_FIELDS)
        writer.writeheader()
        rows = connection.execute(
            """
            SELECT uid, nickname, level, following, follower, matched, reason, scanned_at
            FROM scanned_accounts
            ORDER BY uid
            """
        )
        for row in rows:
            writer.writerow(
                {
                    "uid": row["uid"],
                    "nickname": row["nickname"] or "",
                    "level": "" if row["level"] is None else row["level"],
                    "following": ""
                    if row["following"] is None
                    else row["following"],
                    "follower": "" if row["follower"] is None else row["follower"],
                    "matched": row["matched"],
                    "reason": row["reason"] or "",
                    "scanned_at": row["scanned_at"],
                }
            )


def migrate_scanned_uids_txt(txt_path: Path, db_path: Path) -> int:
    if not txt_path.exists():
        return 0
    init_scanned_db(db_path)
    scanned_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    inserted = 0
    with _connect(db_path) as connection, txt_path.open("r", encoding="utf-8") as file:
        for line in file:
            text = line.strip()
            if not text.isdigit():
                continue
            cursor = connection.execute(
                """
                INSERT OR IGNORE INTO scanned_accounts (
                    uid, nickname, level, following, follower,
                    completed, matched, reason, scanned_at
                )
                VALUES (?, NULL, NULL, NULL, NULL, 1, 0, ?, ?)
                """,
                (
                    int(text),
                    "migrated from scanned_uids_file",
                    scanned_at,
                ),
            )
            inserted += cursor.rowcount
    return inserted


def _connect(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    return connection


def _ensure_column(
    connection: sqlite3.Connection, column_name: str, column_type: str
) -> None:
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(scanned_accounts)")
    }
    if column_name not in columns:
        connection.execute(
            f"ALTER TABLE scanned_accounts ADD COLUMN {column_name} {column_type}"
        )


def _table_exists(connection: sqlite3.Connection, table_name: str) -> bool:
    row = connection.execute(
        """
        SELECT 1
        FROM sqlite_master
        WHERE type = 'table' AND name = ?
        LIMIT 1
        """,
        (table_name,),
    ).fetchone()
    return row is not None


def _ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
