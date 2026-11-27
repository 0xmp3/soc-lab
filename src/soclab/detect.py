"""A small streaming detection engine.

This is the baseline the agent has to beat, and the thing slice 4 turns into a test suite.
It is deliberately rule-based and boring: four detections, each with a threshold you can
argue about, each emitting a Finding with the evidence that triggered it.

Streaming, not batch, because the premise of the harness is that events arrive over time.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .eval.metrics import Finding
from .events import Event

_SHELL_META = re.compile(r"[;|&`$(){}<>]|\.\./|\bcurl\b|\bwget\b|\bnc\b")

# The passwords every scanner tries. A rule that fires on these fires on the background
# rate forever — that is the difference between a detection and a noise generator, and it
# is the single most useful thing the false-positive metric taught this project.
COMMON_PASSWORDS: frozenset[str] = frozenset(
    {
        "123456", "password", "root", "admin", "12345678", "qwerty", "letmein",
        "toor", "1234", "12345", "111111", "123456789", "admin123", "password1",
        "P@ssw0rd", "guest", "test", "ubuntu", "pi", "raspberry", "default", "changeme",
    }
)


@dataclass
class _Window:
    """A deque of timestamps kept inside a sliding window."""

    span: timedelta
    items: deque = field(default_factory=deque)

    def add(self, ts: datetime) -> int:
        self.items.append(ts)
        cutoff = ts - self.span
        while self.items and self.items[0] < cutoff:
            self.items.popleft()
        return len(self.items)


class Detector:
    """Feeds on events, emits findings."""

    def __init__(
        self,
        *,
        brute_force_threshold: int = 50,
        brute_force_window: timedelta = timedelta(minutes=15),
        stuffing_min_ips: int = 5,
        stuffing_window: timedelta = timedelta(minutes=30),
        cooldown: timedelta = timedelta(minutes=30),
    ) -> None:
        self.brute_force_threshold = brute_force_threshold
        self.brute_force_window = brute_force_window
        self.stuffing_min_ips = stuffing_min_ips
        self.stuffing_window = stuffing_window
        self.cooldown = cooldown

        self._failures: dict[str, _Window] = defaultdict(
            lambda: _Window(self.brute_force_window)
        )
        self._last_fired: dict[str, datetime] = {}
        self._session_success: dict[str, Event] = {}
        self._password_ips: dict[str, dict[str, datetime]] = defaultdict(dict)
        self._findings: list[Finding] = []
        self._counter = 0

    # ---- public --------------------------------------------------------

    def feed(self, event: Event) -> list[Finding]:
        """Process one event, return any findings it produced."""
        produced: list[Finding] = []
        if event.is_login_failure:
            produced.extend(self._on_failure(event))
        elif event.is_login_success:
            self._session_success[event.session or ""] = event
        elif event.eventid == "cowrie.session.file_download":
            produced.extend(self._on_download(event))
        self._findings.extend(produced)
        return produced

    def run(self, events) -> list[Finding]:
        for event in events:
            self.feed(event)
        return self._findings

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    # ---- rules ---------------------------------------------------------

    def _emit(self, **kwargs) -> Finding:
        self._counter += 1
        return Finding(id=f"d{self._counter:04d}", **kwargs)

    def _cooled_down(self, key: str, ts: datetime) -> bool:
        last = self._last_fired.get(key)
        if last is not None and ts - last < self.cooldown:
            return False
        self._last_fired[key] = ts
        return True

    def _on_failure(self, event: Event) -> list[Finding]:
        out: list[Finding] = []

        # Rule 4: shell metacharacters in a credential field.
        if event.username and _SHELL_META.search(event.username):
            out.append(
                self._emit(
                    title="Shell metacharacters in SSH username",
                    detection="username-command-injection",
                    start=event.ts,
                    end=event.ts,
                    src_ips=(event.src_ip,),
                    confidence="High",
                    mitre="T1059",
                    evidence=(event.message or event.username,),
                    recommendations=("create incident", "block_ip"),
                )
            )

        # Rule 1: a burst of failures from one source.
        count = self._failures[event.src_ip].add(event.ts)
        if count >= self.brute_force_threshold and self._cooled_down(
            f"bf:{event.src_ip}", event.ts
        ):
            out.append(
                self._emit(
                    title=f"SSH brute force from {event.src_ip}",
                    detection="ssh-bruteforce-burst",
                    start=event.ts - self.brute_force_window,
                    end=event.ts,
                    src_ips=(event.src_ip,),
                    confidence="High",
                    mitre="T1110",
                    evidence=(f"{count} failed logins in {self.brute_force_window}",),
                    recommendations=("create incident", "block_ip"),
                )
            )

        # Rule 3: many sources sharing one password — the case a per-IP threshold misses.
        # Common passwords are excluded: they are the background rate, not a campaign.
        if event.password and event.password not in COMMON_PASSWORDS:
            self._password_ips[event.password][event.src_ip] = event.ts
            cutoff = event.ts - self.stuffing_window
            recent = {
                ip: ts
                for ip, ts in self._password_ips[event.password].items()
                if ts >= cutoff
            }
            self._password_ips[event.password] = recent
            if len(recent) >= self.stuffing_min_ips and self._cooled_down(
                f"cs:{event.password}", event.ts
            ):
                out.append(
                    self._emit(
                        title=f"Credential stuffing: {len(recent)} sources, one password",
                        detection="credential-stuffing-multi-ip",
                        start=cutoff,
                        end=event.ts,
                        src_ips=tuple(sorted(recent)),
                        confidence="Medium",
                        mitre="T1110.004",
                        evidence=(
                            f"{len(recent)} distinct sources used the same password "
                            f"within {self.stuffing_window}",
                        ),
                        recommendations=("monitor", "create incident"),
                    )
                )
        return out

    def _on_download(self, event: Event) -> list[Finding]:
        success = self._session_success.get(event.session or "")
        if success is None or success.protocol != "telnet":
            return []
        return [
            self._emit(
                title=f"Telnet default credentials followed by payload download",
                detection="telnet-default-creds-download",
                start=success.ts,
                end=event.ts,
                src_ips=(event.src_ip,),
                confidence="High",
                mitre="T1105",
                evidence=(
                    f"login {success.username}/{success.password} succeeded",
                    f"downloaded {event.url or 'unknown'}",
                ),
                recommendations=("create incident", "block_ip"),
            )
        ]
