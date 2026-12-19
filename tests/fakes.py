"""A fake HTTP client that answers from a dict and records every call."""

from __future__ import annotations

from agent_iam_scanner.adapters.http import ApiError, check_read_only


class FakeHttp:
    def __init__(self, routes: dict[str, object]):
        # A route value is a response dict, an int status to fail with, or a
        # list of response dicts served one per call (for paging).
        self.routes = routes
        self.calls: list[tuple[str, str]] = []

    def _answer(self, method: str, url: str) -> dict:
        check_read_only(method, url)
        self.calls.append((method, url))
        key = url.split("?", 1)[0] if url.split("?", 1)[0] in self.routes else url
        if key not in self.routes:
            raise ApiError(404, url, "no fake route")
        value = self.routes[key]
        if isinstance(value, int):
            raise ApiError(value, url, "fake error")
        if isinstance(value, list):
            value = value.pop(0)
        if isinstance(value, int):
            raise ApiError(value, url, "fake error")
        return value  # type: ignore[return-value]

    def get(self, url, params=None):
        return self._answer("GET", url)

    def post(self, url, body):
        return self._answer("POST", url)
