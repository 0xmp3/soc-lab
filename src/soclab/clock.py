"""Virtual clock for deterministic replay.

The harness must be able to run a 24-hour capture in 30 seconds and still preserve the
*shape* of the traffic — bursts stay bursts, quiet stays quiet. So the clock maps capture
time onto wall time by a speed factor, and the mapping is a pure function of the first
event's timestamp, which makes a replay reproducible.

speed = 0    -> as fast as the sink allows (no sleeping at all)
speed = 60   -> one minute of capture per second of wall time
speed = 1    -> real time
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Callable


@dataclass
class VirtualClock:
    speed: float = 0.0
    # Injectable for tests: no real sleeping, no real wall clock.
    sleep: Callable[[float], None] = time.sleep
    now: Callable[[], float] = time.monotonic

    _origin_capture: datetime | None = field(default=None, init=False)
    _origin_wall: float | None = field(default=None, init=False)
    slept: float = field(default=0.0, init=False)

    def start(self, first_ts: datetime) -> None:
        self._origin_capture = first_ts
        self._origin_wall = self.now()

    def wait_until(self, ts: datetime) -> None:
        """Block until capture time `ts` is due. No-op at speed 0."""
        if self.speed <= 0:
            return
        if self._origin_capture is None:
            self.start(ts)
        assert self._origin_wall is not None
        offset = (ts - self._origin_capture).total_seconds() / self.speed
        target = self._origin_wall + offset
        delay = target - self.now()
        if delay > 0:
            self.sleep(delay)
            self.slept += delay

    def elapsed(self) -> float:
        if self._origin_wall is None:
            return 0.0
        return self.now() - self._origin_wall


def scaled_duration(span: timedelta, speed: float) -> float:
    """How long `span` of capture takes at `speed`. 0 means unbounded."""
    if speed <= 0:
        return 0.0
    return span.total_seconds() / speed
