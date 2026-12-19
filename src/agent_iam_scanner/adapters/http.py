"""A small HTTP client that can only read.

Every live call the collectors make goes through here. GET is always allowed.
POST is allowed only for a short list of API methods that read data but use
POST (getIamPolicy, Graph getByIds). Anything else raises before a request
is sent, so a bug in an adapter cannot change a cloud estate.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any, Protocol

READ_ONLY_POSTS = (
    re.compile(r"^https://cloudresourcemanager\.googleapis\.com/v[13]/[^?]+:getIamPolicy$"),
    re.compile(r"^https://graph\.microsoft\.com/(v1\.0|beta)/directoryObjects/getByIds$"),
)


class ApiError(RuntimeError):
    def __init__(self, status: int, url: str, body: str = ""):
        super().__init__(f"HTTP {status} from {url}: {body[:300]}")
        self.status = status
        self.url = url


class WriteBlocked(RuntimeError):
    pass


class Http(Protocol):
    def get(self, url: str, params: dict[str, Any] | None = None) -> dict: ...

    def post(self, url: str, body: dict) -> dict: ...


def check_read_only(method: str, url: str) -> None:
    if method == "GET":
        return
    if method == "POST" and any(p.match(url) for p in READ_ONLY_POSTS):
        return
    raise WriteBlocked(f"{method} {url} is not on the read-only list")


class RequestsHttp:
    """Wraps a requests-style session. `headers_for(url)` adds auth headers."""

    def __init__(self, session: Any, headers_for: Callable[[str], dict[str, str]] | None = None):
        self._session = session
        self._headers_for = headers_for or (lambda _url: {})

    def _send(self, method: str, url: str, **kwargs: Any) -> dict:
        check_read_only(method, url)
        resp = self._session.request(
            method, url, headers=self._headers_for(url), timeout=60, **kwargs
        )
        if resp.status_code >= 400:
            raise ApiError(resp.status_code, url, resp.text)
        return resp.json() if resp.content else {}

    def get(self, url: str, params: dict[str, Any] | None = None) -> dict:
        return self._send("GET", url, params=params)

    def post(self, url: str, body: dict) -> dict:
        return self._send("POST", url, json=body)


def paged(
    http: Http,
    url: str,
    items_key: str,
    params: dict[str, Any] | None = None,
    token_param: str = "pageToken",
    token_key: str = "nextPageToken",
    max_pages: int = 100,
) -> Iterator[dict]:
    """Google-style paging (pageToken / nextPageToken)."""
    params = dict(params or {})
    for _ in range(max_pages):
        doc = http.get(url, params)
        yield from doc.get(items_key, [])
        token = doc.get(token_key)
        if not token:
            return
        params[token_param] = token


def paged_next_link(http: Http, url: str, max_pages: int = 100) -> Iterator[dict]:
    """Azure and Graph style paging (value / nextLink or @odata.nextLink)."""
    next_url: str | None = url
    for _ in range(max_pages):
        if not next_url:
            return
        doc = http.get(next_url)
        yield from doc.get("value", [])
        next_url = doc.get("nextLink") or doc.get("@odata.nextLink")
