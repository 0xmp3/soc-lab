"""The replay harness.

Source -> clock -> batches -> sink. That is the whole thing, and it is deliberately small:
the value is in the properties it guarantees, not in the code volume.

  * **Deterministic.** Batch boundaries are every N events, not every N seconds, so the
    same input produces the same batches in the same order regardless of machine speed.
  * **Rate-controlled.** The clock maps capture time onto wall time, so a 24-hour capture
    can run in 30 seconds and still keep its bursts and its quiet stretches.
  * **Resumable by construction.** `limit` and `start_after` let a test replay a window
    without touching the rest of the capture.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Iterable

from .clock import VirtualClock
from .events import Event
from .sinks.base import Sink
from .sources.base import EventSource


@dataclass
class ReplayStats:
    events: int = 0
    batches: int = 0
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    wall_seconds: float = 0.0
    capture_seconds: float = 0.0
    per_batch: list[int] = field(default_factory=list)

    @property
    def events_per_second(self) -> float:
        # Guard the divide, but note that a sub-millisecond replay is not a meaningful
        # throughput sample — callers should say so rather than trust the number.
        return self.events / max(self.wall_seconds, 1e-9)

    @property
    def timing_is_meaningful(self) -> bool:
        return self.wall_seconds >= 0.01

    @property
    def speedup(self) -> float:
        """How many times faster than real time the replay ran."""
        if self.capture_seconds <= 0:
            return 0.0
        return self.capture_seconds / max(self.wall_seconds, 1e-9)

    def as_dict(self) -> dict:
        return {
            "events": self.events,
            "batches": self.batches,
            "first_ts": self.first_ts.isoformat() if self.first_ts else None,
            "last_ts": self.last_ts.isoformat() if self.last_ts else None,
            "wall_seconds": round(self.wall_seconds, 6),
            "capture_seconds": round(self.capture_seconds, 3),
            "events_per_second": round(self.events_per_second, 1),
            "speedup": round(self.speedup, 1),
        }


def replay(
    source: EventSource,
    sink: Sink,
    *,
    speed: float = 0.0,
    batch_size: int = 500,
    limit: int | None = None,
    start_after: datetime | None = None,
    stop_at: datetime | None = None,
    clock: VirtualClock | None = None,
    progress: Callable[[ReplayStats], None] | None = None,
) -> ReplayStats:
    """Push every event from `source` into `sink`, in order, at `speed`.

    `start_after` and `stop_at` bound the replay by capture time rather than by count, so a
    test can replay one day of a nine-day capture without assuming an even event rate.
    """
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1")
    clock = clock or VirtualClock(speed=speed)
    clock.speed = speed

    stats = ReplayStats()
    batch: list[Event] = []
    started = time.perf_counter()

    def flush() -> None:
        if not batch:
            return
        sink.write(batch)
        stats.batches += 1
        stats.per_batch.append(len(batch))
        batch.clear()
        if progress is not None:
            progress(stats)

    for event in source.iter_events():
        if start_after is not None and event.ts <= start_after:
            continue
        if stop_at is not None and event.ts > stop_at:
            break
        if stats.first_ts is None:
            stats.first_ts = event.ts
            clock.start(event.ts)
        clock.wait_until(event.ts)
        batch.append(event)
        stats.events += 1
        stats.last_ts = event.ts
        if len(batch) >= batch_size:
            flush()
        if limit is not None and stats.events >= limit:
            break

    flush()
    sink.close()
    stats.wall_seconds = time.perf_counter() - started
    if stats.first_ts and stats.last_ts:
        stats.capture_seconds = (stats.last_ts - stats.first_ts).total_seconds()
    return stats


def replay_to_file(
    source: EventSource,
    out_path: str,
    *,
    speed: float = 0.0,
    batch_size: int = 500,
    limit: int | None = None,
) -> ReplayStats:
    """Convenience: replay into the dry-run sink."""
    from .sinks.dryrun import DryRunSink

    sink = DryRunSink(out_path)
    return replay(source, sink, speed=speed, batch_size=batch_size, limit=limit)


def count_events(events: Iterable[Event]) -> int:
    return sum(1 for _ in events)
