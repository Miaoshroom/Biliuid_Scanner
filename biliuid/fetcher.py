from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests


CARD_API_URL = "https://api.bilibili.com/x/web-interface/card"
SPACE_INFO_API_URL = "https://api.bilibili.com/x/space/acc/info"
PROFILE_API_URLS = {
    "card": CARD_API_URL,
    "space_info": SPACE_INFO_API_URL,
}
USER_AGENT = "BiliuidScanner/0.1 low-frequency public-profile-check"
RETRY_HTTP_STATUSES = {403, 412, 429}
NOT_FOUND_CODES = {-400, -404}
RETRY_API_CODES = {-352, -403, -412, -509, -799}
LIMIT_KEYWORDS = (
    "验证码",
    "访问受限",
    "安全验证",
    "非法访问",
    "风控",
    "频繁",
    "请求被拦截",
    "captcha",
    "forbidden",
    "too many requests",
    "risk",
    "blocked",
)
RETRY_LIMIT_KEYWORDS = LIMIT_KEYWORDS


@dataclass(frozen=True)
class FetchResult:
    uid: int
    completed: bool
    should_stop: bool
    nickname: str | None = None
    level: int | None = None
    following: int | None = None
    follower: int | None = None
    retryable: bool = False
    retry_after_seconds: float | None = None
    reason: str = ""


def fetch_nickname(uid: int, timeout: float) -> FetchResult:
    return fetch_profile(uid, timeout, "card")


def fetch_profile(uid: int, timeout: float, api_mode: str) -> FetchResult:
    url = PROFILE_API_URLS.get(api_mode)
    if url is None:
        return FetchResult(
            uid=uid,
            completed=False,
            should_stop=True,
            reason=f"unknown profile_api: {api_mode}",
        )

    try:
        response = requests.get(
            url,
            params={"mid": uid},
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json,text/plain,*/*",
                "Referer": "https://www.bilibili.com/",
            },
            timeout=timeout,
        )
    except requests.RequestException as exc:
        return FetchResult(
            uid=uid,
            completed=False,
            should_stop=False,
            reason=f"network request did not complete: {exc}",
        )

    status = response.status_code
    text = response.text
    if status in RETRY_HTTP_STATUSES:
        return _retryable_result(uid, f"platform returned HTTP {status}")
    if status == 404:
        return FetchResult(uid=uid, completed=True, should_stop=False, reason="not found")
    if status != 200:
        return FetchResult(
            uid=uid,
            completed=False,
            should_stop=False,
            reason=f"unexpected HTTP {status}",
        )

    return _from_json_response(uid, response)


def _from_json_response(uid: int, response: requests.Response) -> FetchResult:
    text = response.text
    try:
        payload = response.json()
    except ValueError:
        if _looks_retry_limited(text):
            return _retryable_result(
                uid, "platform returned a temporary rate-limit page"
            )
        if _looks_limited(text):
            return _retryable_result(
                uid, "platform returned a verification or access-limit page"
            )
        return FetchResult(
            uid=uid,
            completed=False,
            should_stop=False,
            reason="response was not JSON",
        )

    if not isinstance(payload, dict):
        return FetchResult(
            uid=uid,
            completed=False,
            should_stop=False,
            reason="response JSON was not an object",
        )

    code = payload.get("code")
    message = str(payload.get("message") or payload.get("msg") or "")
    if code == 0:
        nickname = _extract_nickname(payload)
        level = _extract_level(payload)
        following = _extract_following(payload)
        follower = _extract_follower(payload)
        return FetchResult(
            uid=uid,
            completed=True,
            should_stop=False,
            nickname=nickname,
            level=level,
            following=following,
            follower=follower,
            reason=_ok_reason(nickname, level, following, follower),
        )

    if isinstance(code, int) and code in NOT_FOUND_CODES:
        return FetchResult(
            uid=uid,
            completed=True,
            should_stop=False,
            reason=message or f"API code {code}",
        )

    if (
        isinstance(code, int)
        and code in RETRY_API_CODES
        or _looks_retry_limited(message)
        or _looks_retry_limited(text[:1000])
    ):
        return _retryable_result(uid, message or f"API code {code}")

    if _looks_limited(message) or _looks_limited(text[:1000]):
        return _retryable_result(uid, message or f"API code {code}")

    return FetchResult(
        uid=uid,
        completed=False,
        should_stop=True,
        reason=message or f"unexpected API code {code}",
    )


def _retryable_result(uid: int, reason: str) -> FetchResult:
    return FetchResult(
        uid=uid,
        completed=False,
        should_stop=False,
        retryable=True,
        reason=reason,
    )


def _extract_nickname(payload: dict[str, Any]) -> str | None:
    data = payload.get("data")
    if not isinstance(data, dict):
        return None
    card = data.get("card")
    if isinstance(card, dict):
        name = card.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    name = data.get("name")
    if isinstance(name, str) and name.strip():
        return name.strip()
    return None


def _extract_level(payload: dict[str, Any]) -> int | None:
    for path in (
        ("data", "card", "level_info", "current_level"),
        ("data", "level_info", "current_level"),
        ("data", "card", "level"),
        ("data", "level"),
    ):
        value = _get_path(payload, path)
        level = _coerce_int(value)
        if level is not None:
            return level
    return None


def _extract_following(payload: dict[str, Any]) -> int | None:
    return _extract_first_int(
        payload,
        (
            ("data", "following"),
            ("data", "card", "following"),
            ("data", "card", "attention"),
        ),
    )


def _extract_follower(payload: dict[str, Any]) -> int | None:
    return _extract_first_int(
        payload,
        (
            ("data", "follower"),
            ("data", "card", "follower"),
            ("data", "card", "fans"),
        ),
    )


def _extract_first_int(
    payload: dict[str, Any], paths: tuple[tuple[str, ...], ...]
) -> int | None:
    for path in paths:
        value = _get_path(payload, path)
        number = _coerce_int(value)
        if number is not None:
            return number
    return None


def _get_path(payload: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = payload
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _coerce_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _ok_reason(
    nickname: str | None,
    level: int | None,
    following: int | None,
    follower: int | None,
) -> str:
    missing = []
    if not nickname:
        missing.append("nickname")
    if level is None:
        missing.append("level")
    if following is None:
        missing.append("following")
    if follower is None:
        missing.append("follower")
    if not missing:
        return "ok"
    return "ok without " + ", ".join(missing)


def _looks_limited(text: str) -> bool:
    lowered = text.lower()
    return any(keyword.lower() in lowered for keyword in LIMIT_KEYWORDS)


def _looks_retry_limited(text: str) -> bool:
    lowered = text.lower()
    return any(keyword.lower() in lowered for keyword in RETRY_LIMIT_KEYWORDS)
