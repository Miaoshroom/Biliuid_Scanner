from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised on Python < 3.11.
    tomllib = None  # type: ignore[assignment]


class ConfigError(ValueError):
    """Raised when config.toml is missing required valid values."""


@dataclass(frozen=True)
class Config:
    digit_lengths: tuple[int, ...]
    uid_start: int
    uid_end: int
    serial_patterns: tuple[str, ...]
    max_requests_per_run: int
    output_csv: Path
    require_level_zero: bool
    scanned_db: Path
    export_scanned_csv: bool
    scanned_csv: Path
    min_suspicious_name_length: int
    max_suspicious_name_length: int
    min_alnum_ratio: float
    profile_api: str = "space_info"
    worker_threads: int = 3
    max_requests_per_second: float = 1.5
    retry_backoff_seconds: float = 60.0
    require_following_zero: bool = False
    require_follower_zero: bool = False
    request_timeout_seconds: float = 10.0
    max_consecutive_failures: int = 3


DEFAULTS: dict[str, Any] = {
    "digit_lengths": [7, 8],
    "uid_start": 1000000,
    "uid_end": 99999999,
    "serial_patterns": ["555", "888", "666"],
    "max_requests_per_run": 100,
    "output_csv": "output.csv",
    "require_level_zero": True,
    "scanned_db": "scanned.sqlite",
    "export_scanned_csv": True,
    "scanned_csv": "scanned.csv",
    "min_suspicious_name_length": 6,
    "max_suspicious_name_length": 20,
    "min_alnum_ratio": 0.8,
    "profile_api": "space_info",
    "worker_threads": 3,
    "max_requests_per_second": 1.5,
    "retry_backoff_seconds": 60,
    "require_following_zero": False,
    "require_follower_zero": False,
    "request_timeout_seconds": 10,
    "max_consecutive_failures": 3,
}


PROFILE_API_MODES = {"card", "space_info"}


def load_config(path: str | Path) -> Config:
    config_path = Path(path).expanduser().resolve()
    try:
        content = config_path.read_bytes()
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {config_path}") from exc

    try:
        user_values = _load_toml(content)
    except ValueError as exc:
        raise ConfigError(f"Invalid TOML in {config_path}: {exc}") from exc

    _validate_known_keys(user_values)
    raw = DEFAULTS | user_values

    base_dir = config_path.parent
    config = Config(
        digit_lengths=_int_tuple(raw["digit_lengths"], "digit_lengths"),
        uid_start=_int_value(raw["uid_start"], "uid_start", minimum=1),
        uid_end=_int_value(raw["uid_end"], "uid_end", minimum=1),
        serial_patterns=_serial_patterns(raw["serial_patterns"]),
        max_requests_per_run=_int_value(
            raw["max_requests_per_run"], "max_requests_per_run", minimum=1
        ),
        output_csv=_resolve_path(base_dir, raw["output_csv"], "output_csv"),
        require_level_zero=_bool_value(raw["require_level_zero"], "require_level_zero"),
        scanned_db=_resolve_path(base_dir, raw["scanned_db"], "scanned_db"),
        export_scanned_csv=_bool_value(
            raw["export_scanned_csv"], "export_scanned_csv"
        ),
        scanned_csv=_resolve_path(base_dir, raw["scanned_csv"], "scanned_csv"),
        min_suspicious_name_length=_int_value(
            raw["min_suspicious_name_length"],
            "min_suspicious_name_length",
            minimum=1,
        ),
        max_suspicious_name_length=_int_value(
            raw["max_suspicious_name_length"],
            "max_suspicious_name_length",
            minimum=1,
        ),
        min_alnum_ratio=_float_value(
            raw["min_alnum_ratio"], "min_alnum_ratio", minimum=0, maximum=1
        ),
        profile_api=_profile_api(raw["profile_api"]),
        worker_threads=_int_value(
            raw["worker_threads"], "worker_threads", minimum=1, maximum=4
        ),
        max_requests_per_second=_float_value(
            raw["max_requests_per_second"],
            "max_requests_per_second",
            minimum=0.1,
            maximum=4.0,
        ),
        retry_backoff_seconds=_float_value(
            raw["retry_backoff_seconds"], "retry_backoff_seconds", minimum=1
        ),
        require_following_zero=_bool_value(
            raw["require_following_zero"], "require_following_zero"
        ),
        require_follower_zero=_bool_value(
            raw["require_follower_zero"], "require_follower_zero"
        ),
        request_timeout_seconds=_float_value(
            raw["request_timeout_seconds"], "request_timeout_seconds", minimum=0.1
        ),
        max_consecutive_failures=_int_value(
            raw["max_consecutive_failures"],
            "max_consecutive_failures",
            minimum=1,
        ),
    )
    _validate_config(config)
    return config


def _load_toml(content: bytes) -> dict[str, Any]:
    if tomllib is not None:
        return tomllib.loads(content.decode("utf-8"))
    return _parse_simple_toml(content.decode("utf-8"))


def _parse_simple_toml(text: str) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for line_number, original_line in enumerate(text.splitlines(), start=1):
        line = _strip_comment(original_line).strip()
        if not line:
            continue
        if line.startswith("["):
            raise ValueError(
                f"line {line_number}: table sections are not supported on Python < 3.11"
            )
        if "=" not in line:
            raise ValueError(f"line {line_number}: expected key = value")
        key, value_text = line.split("=", 1)
        key = key.strip()
        value_text = value_text.strip()
        if not key or not key.replace("_", "").isalnum():
            raise ValueError(f"line {line_number}: invalid key")
        lowered = value_text.lower()
        if lowered == "true":
            values[key] = True
            continue
        if lowered == "false":
            values[key] = False
            continue
        try:
            values[key] = ast.literal_eval(value_text)
        except (SyntaxError, ValueError) as exc:
            raise ValueError(f"line {line_number}: invalid value for {key}") from exc
    return values


def _strip_comment(line: str) -> str:
    quote: str | None = None
    escaped = False
    for index, char in enumerate(line):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote == '"':
            escaped = True
            continue
        if char in {"'", '"'}:
            if quote == char:
                quote = None
            elif quote is None:
                quote = char
            continue
        if char == "#" and quote is None:
            return line[:index]
    return line


def _validate_config(config: Config) -> None:
    if config.uid_start > config.uid_end:
        raise ConfigError("uid_start must be less than or equal to uid_end")
    if config.min_suspicious_name_length > config.max_suspicious_name_length:
        raise ConfigError(
            "min_suspicious_name_length must be <= max_suspicious_name_length"
        )


def _validate_known_keys(values: dict[str, Any]) -> None:
    unknown_keys = sorted(set(values) - set(DEFAULTS))
    if unknown_keys:
        keys = ", ".join(unknown_keys)
        raise ConfigError(f"Unsupported config key(s): {keys}")


def _resolve_path(base_dir: Path, value: Any, name: str) -> Path:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"{name} must be a non-empty string path")
    path = Path(value).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return path


def _int_tuple(value: Any, name: str) -> tuple[int, ...]:
    if not isinstance(value, list) or not value:
        raise ConfigError(f"{name} must be a non-empty array of positive integers")
    numbers = tuple(_int_value(item, name, minimum=1) for item in value)
    return tuple(sorted(set(numbers)))


def _serial_patterns(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ConfigError("serial_patterns must be an array of digit strings")
    patterns: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise ConfigError("serial_patterns entries must be non-empty strings")
        if not item.isdigit():
            raise ConfigError("serial_patterns entries must contain digits only")
        patterns.append(item)
    return tuple(dict.fromkeys(patterns))


def _profile_api(value: Any) -> str:
    if not isinstance(value, str) or value not in PROFILE_API_MODES:
        modes = ", ".join(sorted(PROFILE_API_MODES))
        raise ConfigError(f"profile_api must be one of: {modes}")
    return value


def _int_value(
    value: Any, name: str, minimum: int, maximum: int | None = None
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name} must be an integer")
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must be <= {maximum}")
    return value


def _bool_value(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"{name} must be true or false")
    return value


def _float_value(
    value: Any, name: str, minimum: float, maximum: float | None = None
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{name} must be a number")
    number = float(value)
    if number < minimum:
        raise ConfigError(f"{name} must be >= {minimum}")
    if maximum is not None and number > maximum:
        raise ConfigError(f"{name} must be <= {maximum}")
    return number
