"""Elastic `_bulk` sink — the reason this project chose Elastic.

`POST /_bulk` takes NDJSON and indexes it at whatever rate you send it. That is what makes
a replay deterministic: same input, same order, same timestamps, same index.

Stdlib only (urllib), so a reviewer needs no pip install to run the harness.

    sink = ElasticBulkSink("https://192.168.7.20:9200", index="cowrie",
                           username="elastic", password="...", verify_tls=False)
    sink.ensure_index()
    sink.write(batch)
"""

from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.request
from typing import Any

from ..events import Event

# Minimal explicit mapping. Without it Elastic guesses, and a honeypot feed with a
# `password` field is exactly the kind of data that produces a mapping explosion.
#
# `number_of_replicas: 0` matters: the default of 1 leaves every shard's replica unassigned
# on a single-node cluster, so the index sits at yellow forever and the health check stops
# being a useful signal.
MAPPING: dict[str, Any] = {
    "settings": {"number_of_replicas": 0},
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "event": {
                "properties": {
                    "kind": {"type": "keyword"},
                    "category": {"type": "keyword"},
                    "action": {"type": "keyword"},
                    "outcome": {"type": "keyword"},
                    "dataset": {"type": "keyword"},
                    "module": {"type": "keyword"},
                    "id": {"type": "keyword"},
                }
            },
            "source": {
                "properties": {
                    "ip": {"type": "ip"},
                    "port": {"type": "long"},
                }
            },
            "destination": {"properties": {"port": {"type": "long"}}},
            "network": {"properties": {"protocol": {"type": "keyword"}}},
            "user": {"properties": {"name": {"type": "keyword"}}},
            "process": {"properties": {"command_line": {"type": "wildcard"}}},
            "url": {"properties": {"full": {"type": "wildcard"}}},
            "file": {"properties": {"hash": {"properties": {"sha256": {"type": "keyword"}}}}},
            "observer": {
                "properties": {"type": {"type": "keyword"}, "name": {"type": "keyword"}}
            },
            "honeypot": {
                "properties": {
                    "eventid": {"type": "keyword"},
                    "session": {"type": "keyword"},
                    "password": {"type": "keyword"},
                }
            },
            "message": {"type": "wildcard"},
        }
    }
}


class ElasticBulkSink:
    name = "elastic"

    def __init__(
        self,
        url: str,
        index: str = "cowrie",
        *,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        verify_tls: bool = True,
        ca_cert: str | None = None,
        verify_hostname: bool = True,
        timeout: float = 30.0,
        max_retries: int = 4,
    ) -> None:
        self.url = url.rstrip("/")
        self.index = index
        self.timeout = timeout
        self.max_retries = max_retries
        self._auth_header = self._build_auth(username, password, api_key)
        self._context = self._build_context(verify_tls, ca_cert, verify_hostname)
        self.accepted = 0
        self.rejected = 0

    @staticmethod
    def _build_context(
        verify_tls: bool, ca_cert: str | None, verify_hostname: bool
    ) -> ssl.SSLContext:
        """Elastic's package mints a self-signed CA and a leaf for the address it had at
        install time. After the NIC moves from NAT to host-only that address changes, so
        the name check fails while the chain is still good.

        Two honest options, in order of preference:

          1. connect by hostname (`https://soc-siem:9200`) with a hosts entry — the leaf
             carries DNS:soc-siem, so full verification passes;
          2. pass `verify_hostname=False`, which keeps CERT_REQUIRED against the pinned lab
             CA and only skips the name check. Acceptable here because the trust anchor is
             this lab's own CA, not the system store: an impostor would need a certificate
             signed by it.
        """
        if ca_cert:
            context = ssl.create_default_context(cafile=ca_cert)
            if not verify_hostname:
                context.check_hostname = False  # chain still verified: CERT_REQUIRED
            return context
        context = ssl.create_default_context()
        if not verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    # ---- auth ----------------------------------------------------------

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

    # ---- http ----------------------------------------------------------

    def _request(
        self, method: str, path: str, body: bytes | None = None, content_type: str = "application/json"
    ) -> tuple[int, bytes]:
        headers = {"Content-Type": content_type}
        if self._auth_header:
            headers["Authorization"] = self._auth_header
        request = urllib.request.Request(
            f"{self.url}{path}", data=body, headers=headers, method=method
        )
        with urllib.request.urlopen(
            request, timeout=self.timeout, context=self._context
        ) as response:
            return response.status, response.read()

    def _request_with_retry(
        self, method: str, path: str, body: bytes | None = None, content_type: str = "application/json"
    ) -> tuple[int, bytes]:
        delay = 1.0
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                return self._request(method, path, body, content_type)
            except urllib.error.HTTPError as exc:
                # 429 and 5xx are worth retrying; 4xx is a bug in the request.
                if exc.code in (429, 502, 503, 504) and attempt < self.max_retries:
                    last_error = exc
                    time.sleep(delay)
                    delay *= 2
                    continue
                detail = exc.read().decode("utf-8", "replace")[:500]
                raise RuntimeError(f"Elastic {method} {path} -> {exc.code}: {detail}") from exc
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.max_retries:
                    last_error = exc
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise RuntimeError(f"Elastic {method} {path} unreachable: {exc}") from exc
        raise RuntimeError(f"Elastic {method} {path} failed after retries: {last_error}")

    # ---- api -----------------------------------------------------------

    def ensure_index(self) -> None:
        """Create the index with an explicit mapping if it does not exist."""
        try:
            self._request("HEAD", f"/{self.index}")
            return
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise
        body = json.dumps(MAPPING).encode()
        self._request("PUT", f"/{self.index}", body)

    def write(self, batch: list[Event]) -> int:
        if not batch:
            return 0
        lines: list[str] = []
        for event in batch:
            lines.append(json.dumps({"index": {"_index": self.index}}))
            lines.append(event.to_jsonl())
        payload = ("\n".join(lines) + "\n").encode("utf-8")

        status, raw = self._request_with_retry(
            "POST", "/_bulk", payload, content_type="application/x-ndjson"
        )
        result = json.loads(raw or b"{}")
        if result.get("errors"):
            failed = sum(
                1
                for item in result.get("items", [])
                if item.get("index", {}).get("status", 200) >= 300
            )
            self.rejected += failed
            self.accepted += len(batch) - failed
            first = next(
                (
                    item["index"]
                    for item in result.get("items", [])
                    if item.get("index", {}).get("status", 200) >= 300
                ),
                {},
            )
            raise RuntimeError(
                f"{failed}/{len(batch)} documents rejected; first error: "
                f"{json.dumps(first.get('error', {}))[:400]}"
            )
        self.accepted += len(batch)
        return len(batch)

    def close(self) -> None:
        pass
