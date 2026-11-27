"""The clock and the replay harness: determinism is the property under test."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from soclab.clock import VirtualClock
from soclab.events import Event
from soclab.replay import replay
from soclab.sources.synthetic import SyntheticSource


class FakeTime:
    """A monotonic clock the test controls."""

    def __init__(self) -> None:
        self.value = 1000.0
        self.slept: list[float] = []

    def now(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.value += seconds


def make_clock(speed: float) -> tuple[VirtualClock, FakeTime]:
    fake = FakeTime()
    return VirtualClock(speed=speed, sleep=fake.sleep, now=fake.now), fake


class TestVirtualClock(unittest.TestCase):
    def test_speed_zero_never_sleeps(self):
        clock, fake = make_clock(0.0)
        start = datetime(2026, 10, 15, tzinfo=timezone.utc)
        clock.start(start)
        clock.wait_until(start + timedelta(hours=5))
        self.assertEqual(fake.slept, [])

    def test_speed_scales_capture_time(self):
        clock, fake = make_clock(60.0)  # one minute of capture per second
        start = datetime(2026, 10, 15, tzinfo=timezone.utc)
        clock.start(start)
        clock.wait_until(start + timedelta(minutes=10))
        self.assertAlmostEqual(sum(fake.slept), 10.0, places=6)

    def test_never_sleeps_for_the_past(self):
        clock, fake = make_clock(1.0)
        start = datetime(2026, 10, 15, tzinfo=timezone.utc)
        clock.start(start)
        clock.wait_until(start - timedelta(hours=1))
        self.assertEqual(fake.slept, [])


class RecordingSink:
    name = "recording"

    def __init__(self) -> None:
        self.batches: list[list[Event]] = []
        self.closed = False

    def write(self, batch: list[Event]) -> int:
        self.batches.append(list(batch))
        return len(batch)

    def close(self) -> None:
        self.closed = True


class TestReplay(unittest.TestCase):
    def setUp(self):
        self.source = SyntheticSource(seed=7, days=0.25)

    def test_batches_are_deterministic(self):
        first, second = RecordingSink(), RecordingSink()
        stats_a = replay(self.source, first, batch_size=100)
        stats_b = replay(self.source, second, batch_size=100)
        self.assertEqual(stats_a.events, stats_b.events)
        self.assertEqual(
            [len(b) for b in first.batches], [len(b) for b in second.batches]
        )
        self.assertEqual(
            [e.ts for b in first.batches for e in b],
            [e.ts for b in second.batches for e in b],
        )

    def test_batch_size_respected(self):
        sink = RecordingSink()
        replay(self.source, sink, batch_size=250)
        self.assertTrue(all(len(b) <= 250 for b in sink.batches))
        self.assertEqual(len(sink.batches[-1]) <= 250, True)

    def test_limit_stops_early(self):
        sink = RecordingSink()
        stats = replay(self.source, sink, batch_size=50, limit=120)
        self.assertEqual(stats.events, 120)

    def test_start_after_skips(self):
        events = list(self.source.iter_events())
        cutoff = events[len(events) // 2].ts
        sink = RecordingSink()
        stats = replay(self.source, sink, batch_size=100, start_after=cutoff)
        self.assertLess(stats.events, len(events))
        self.assertGreater(stats.first_ts, cutoff)

    def test_sink_closed(self):
        sink = RecordingSink()
        replay(self.source, sink, batch_size=100)
        self.assertTrue(sink.closed)

    def test_stats_span_matches_events(self):
        sink = RecordingSink()
        stats = replay(self.source, sink, batch_size=100)
        events = [e for b in sink.batches for e in b]
        self.assertEqual(stats.first_ts, events[0].ts)
        self.assertEqual(stats.last_ts, events[-1].ts)
        self.assertGreater(stats.capture_seconds, 0)


if __name__ == "__main__":
    unittest.main()
