"""Query execution.

Two executors: one talks to Elastic's `_query` endpoint, one returns canned results so the
agent loop can be tested without a SIEM. Same interface, so the loop does not care.
"""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Protocol


@dataclass
class QueryResult:
    columns: list[str] = field(default_factory=list)
    rows: list[list] = field(default_factory=list)
    took_ms: float = 0.0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def row_count(self) -> int:
        return len(self.rows)


class Executor(Protocol):
    def run(self, query: str) -> QueryResult: ...


class ElasticExecutor:
    """Runs ES|QL via `POST /_query?format=json`."""

    def __init__(
        self,
        url: str,
        *,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        verify_tls: bool = True,
        ca_cert: str | None = None,
        verify_hostname: bool = True,
        timeout: float = 60.0,
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._auth = self._build_auth(username, password, api_key)
        if ca_cert:
            # See ElasticBulkSink._build_context for why hostname checking is separately
            # switchable: the leaf is minted for the address at install time.
            self._context = ssl.create_default_context(cafile=ca_cert)
            if not verify_hostname:
                self._context.check_hostname = False
        else:
            self._context = ssl.create_default_context()
            if not verify_tls:
                self._context.check_hostname = False
                self._context.verify_mode = ssl.CERT_NONE

    @staticmethod
    def _build_auth(
        username: str | None, password: str | None, api_key: str | None
    ) -> str | None:
        if api_key:
            return f"ApiKey {api_key}"
        if username is not None and password is not None:
            token = base64.b64encode(f"{username}:{password}".encode()).decode()
            return f"Basic {token}"
        return None

    def run(self, query: str) -> QueryResult:
        headers = {"Content-Type": "application/json"}
        if self._auth:
            headers["Authorization"] = self._auth
        request = urllib.request.Request(
            f"{self.url}/_query?format=json",
            data=json.dumps({"query": query}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        started = time.monotonic()
        try:
            with urllib.request.urlopen(
                request, timeout=self.timeout, context=self._context
            ) as response:
                body = json.loads(response.read())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")
            try:
                reason = json.loads(detail).get("error", {}).get("reason", detail)
            except json.JSONDecodeError:
                reason = detail
            return QueryResult(error=f"HTTP {exc.code}: {reason}"[:800])
        except urllib.error.URLError as exc:
            return QueryResult(error=f"unreachable: {exc}")
        took = (time.monotonic() - started) * 1000

        columns = [c.get("name", "") for c in body.get("columns", [])]
        rows = body.get("values", [])
        return QueryResult(columns=columns, rows=rows, took_ms=took)


class DryRunExecutor:
    """Canned results, keyed by a substring of the query.

    `responses` maps a substring to a QueryResult; the first match wins. A callable is also
    accepted, for tests that want to inspect the query.
    """

    def __init__(
        self,
        responses: dict[str, QueryResult] | Callable[[str], QueryResult] | None = None,
        default: QueryResult | None = None,
    ) -> None:
        self.responses = responses or {}
        self.default = default or QueryResult(columns=["count"], rows=[[0]], took_ms=0.0)
        self.queries: list[str] = []

    def run(self, query: str) -> QueryResult:
        self.queries.append(query)
        if callable(self.responses):
            return self.responses(query)
        for needle, result in self.responses.items():
            if needle in query:
                return result
        return self.default
