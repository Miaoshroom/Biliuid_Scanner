from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import urllib.parse

import requests


CARD_API_URL = "https://api.bilibili.com/x/web-interface/card?mid={uid}"
USER_AGENT = "BiliuidScanner/0.1 low-frequency public-profile-check"
STOP_HTTP_STATUSES = {403, 412, 429}
NOT_FOUND_CODES = {-400, -404}
STOP_API_CODES = {-352, -403, -412, -509, -799}
LIMIT_KEYWORDS = (
    "验证码",
    "访问受限",
    "安全验证",
    "风控",
    "频繁",
    "请求被拦截",
    "captcha",
    "forbidden",
    "too many requests",
    "risk",
    "blocked",
)


@dataclass(frozen=True)
class FetchResult:
    uid: int
    completed: bool
    should_stop: bool
    nickname: str | None = None
    level: int | None = None
    reason: str = ""


def fetch_nickname(uid: int, timeout: float) -> FetchResult:
    url = CARD_API_URL.format(uid=urllib.parse.quote(str(uid)))

    try:
        response = requests.get(
            url,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/json,text/plain,*/*",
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
    if status in STOP_HTTP_STATUSES:
        return FetchResult(
            uid=uid,
            completed=False,
            should_stop=True,
            reason=f"platform returned HTTP {status}",
        )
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
        if _looks_limited(text):
            return FetchResult(
                uid=uid,
                completed=False,
                should_stop=True,
                reason="platform returned a verification or access-limit page",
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
        return FetchResult(
            uid=uid,
            completed=True,
            should_stop=False,
            nickname=nickname,
            level=level,
            reason=_ok_reason(nickname, level),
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
        and code in STOP_API_CODES
        or _looks_limited(message)
        or _looks_limited(text[:1000])
    ):
        return FetchResult(
            uid=uid,
            completed=False,
            should_stop=True,
            reason=message or f"API code {code}",
        )

    return FetchResult(
        uid=uid,
        completed=False,
        should_stop=True,
        reason=message or f"unexpected API code {code}",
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
        level = _coerce_level(value)
        if level is not None:
            return level
    return None


def _get_path(payload: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = payload
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def _coerce_level(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _ok_reason(nickname: str | None, level: int | None) -> str:
    if nickname and level is not None:
        return "ok"
    if nickname:
        return "ok without level"
    if level is not None:
        return "ok without nickname"
    return "ok without nickname or level"


def _looks_limited(text: str) -> bool:
    lowered = text.lower()
    return any(keyword.lower() in lowered for keyword in LIMIT_KEYWORDS)
