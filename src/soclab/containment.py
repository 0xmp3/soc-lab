"""Containment actions against a lab endpoint.

The agent decides; this executes. Deliberately thin: it talks to the endpoint agent over the
host-only network, with a shared token, and returns the endpoint's own view of its state
rather than trusting that the request was honoured.

Nothing here touches a real EDR. The point of the slice is that the *decision* and its blast
radius are real, executed against a real firewall on a real host, while the compromise that
prompted it is a replay.
"""

from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass


class ContainmentError(RuntimeError):
    pass


@dataclass
class EndpointState:
    host: str
    isolated: bool
    since: str | None = None
    reason: str | None = None
    message: str = ""

    @classmethod
    def from_payload(cls, payload: dict, default_host: str = "") -> "EndpointState":
        return cls(
            host=str(payload.get("host", default_host)),
            isolated=bool(payload.get("isolated", False)),
            since=payload.get("since"),
            reason=payload.get("reason"),
            message=str(payload.get("message", "")),
        )


class EndpointAgent:
    """Client for the lab endpoint agent (`scripts/lab-endpoint-agent.py`)."""

    def __init__(
        self,
        url: str,
        token: str,
        *,
        timeout: float = 10.0,
        verify_tls: bool = True,
    ) -> None:
        self.url = url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self._context = ssl.create_default_context()
        if not verify_tls:
            self._context.check_hostname = False
            self._context.verify_mode = ssl.CERT_NONE

    # ---- transport -----------------------------------------------------

    def _post(self, path: str, payload: dict) -> dict:
        body = json.dumps({**payload, "token": self.token}).encode("utf-8")
        request = urllib.request.Request(
            f"{self.url}{path}",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self.timeout, context=self._context
            ) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise ContainmentError(f"{path} rejected: {exc.code} {detail}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ContainmentError(f"{path} unreachable at {self.url}: {exc}") from exc

    def _get(self, path: str) -> dict:
        try:
            with urllib.request.urlopen(
                f"{self.url}{path}", timeout=self.timeout, context=self._context
            ) as response:
                return json.loads(response.read() or b"{}")
        except (urllib.error.URLError, TimeoutError) as exc:
            raise ContainmentError(f"{path} unreachable at {self.url}: {exc}") from exc

    # ---- actions -------------------------------------------------------

    def health(self) -> EndpointState:
        return EndpointState.from_payload(self._get("/health"))

    def isolate(self, reason: str, seconds: int = 300) -> EndpointState:
        return EndpointState.from_payload(
            self._post("/isolate", {"reason": reason, "seconds": seconds})
        )

    def release(self, reason: str = "requested") -> EndpointState:
        return EndpointState.from_payload(self._post("/release", {"reason": reason}))


def endpoint_handler(agents: dict[str, EndpointAgent]):
    """Build an ActionGate handler that maps a target name to a registered agent.

    Unknown targets raise rather than being ignored: an action for a host we have no agent
    for is a routing bug, and silently doing nothing would look like success.
    """

    def handle(action_name: str, target: str, reason: str) -> dict:
        agent = agents.get(target)
        if agent is None:
            raise ContainmentError(
                f"no agent registered for target {target!r}; known: {sorted(agents)}"
            )
        if action_name == "isolate_host":
            state = agent.isolate(reason=reason)
        elif action_name == "release_host":
            state = agent.release(reason=reason)
        else:
            raise ContainmentError(f"no endpoint implementation for action {action_name!r}")
        return {
            "host": state.host,
            "isolated": state.isolated,
            "since": state.since,
            "message": state.message,
        }

    return handle
