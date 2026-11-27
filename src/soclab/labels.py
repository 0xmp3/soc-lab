"""Ground truth.

Detection recall is meaningless without labels, and a "quiet" window in honeypot data is
never quiet — background scanning is constant. So the label set carries two things:

  * campaigns — windows that a detection is *supposed* to fire on
  * baseline_windows — windows with no campaign, used to count false positives

Both are needed before any number in the eval means anything.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from .events import parse_ts


@dataclass(frozen=True, slots=True)
class Campaign:
    id: str
    kind: str
    start: datetime
    end: datetime
    src_ips: list[str] = field(default_factory=list)
    expected_detection: str | None = None
    note: str = ""

    def contains(self, ts: datetime) -> bool:
        return self.start <= ts <= self.end

    def overlaps(self, start: datetime, end: datetime) -> bool:
        return start <= self.end and end >= self.start

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "start": self.start.isoformat(),
            "end": self.end.isoformat(),
            "src_ips": list(self.src_ips),
            "expected_detection": self.expected_detection,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Campaign":
        return cls(
            id=data["id"],
            kind=data["kind"],
            start=parse_ts(data["start"]),
            end=parse_ts(data["end"]),
            src_ips=list(data.get("src_ips") or []),
            expected_detection=data.get("expected_detection"),
            note=data.get("note", ""),
        )


@dataclass
class LabelSet:
    campaigns: list[Campaign] = field(default_factory=list)
    baseline_windows: list[tuple[datetime, datetime]] = field(default_factory=list)
    # Source addresses seen in the capture that belong to no labelled campaign. In honeypot
    # data this is the real baseline: background scanning is constant, so a "quiet" window
    # does not exist, but a source that never joins a campaign does.
    baseline_ips: list[str] = field(default_factory=list)
    source: str = "unknown"

    # ---- queries -------------------------------------------------------

    def campaign_for(self, ts: datetime, src_ip: str | None = None) -> Campaign | None:
        for campaign in self.campaigns:
            if not campaign.contains(ts):
                continue
            if src_ip is None or not campaign.src_ips or src_ip in campaign.src_ips:
                return campaign
        return None

    def in_baseline(self, ts: datetime) -> bool:
        return any(start <= ts <= end for start, end in self.baseline_windows)

    @property
    def campaign_ips(self) -> set[str]:
        return {ip for campaign in self.campaigns for ip in campaign.src_ips}

    def is_baseline_ip(self, ip: str) -> bool:
        return ip in set(self.baseline_ips) if self.baseline_ips else False

    @property
    def baseline_hours(self) -> float:
        total = sum((end - start).total_seconds() for start, end in self.baseline_windows)
        return total / 3600.0

    @property
    def span(self) -> tuple[datetime, datetime] | None:
        if not self.campaigns and not self.baseline_windows:
            return None
        starts = [c.start for c in self.campaigns] + [w[0] for w in self.baseline_windows]
        ends = [c.end for c in self.campaigns] + [w[1] for w in self.baseline_windows]
        return min(starts), max(ends)

    # ---- io ------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "campaigns": [c.to_dict() for c in self.campaigns],
            "baseline_windows": [
                {"start": s.isoformat(), "end": e.isoformat()}
                for s, e in self.baseline_windows
            ],
            "baseline_ips": list(self.baseline_ips),
        }

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "LabelSet":
        return cls(
            campaigns=[Campaign.from_dict(c) for c in data.get("campaigns", [])],
            baseline_windows=[
                (parse_ts(w["start"]), parse_ts(w["end"]))
                for w in data.get("baseline_windows", [])
            ],
            baseline_ips=list(data.get("baseline_ips", [])),
            source=data.get("source", "unknown"),
        )

    @classmethod
    def load(cls, path: Path) -> "LabelSet":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))


def labels_from_source(source: Any) -> LabelSet:
    """Pull labels off a source that carries them (the synthetic one does)."""
    return LabelSet(
        campaigns=list(getattr(source, "campaigns", [])),
        baseline_windows=list(getattr(source, "baseline_windows", [])),
        source=getattr(source, "name", "unknown"),
    )


def merge(windows: Iterable[tuple[datetime, datetime]]) -> list[tuple[datetime, datetime]]:
    """Merge overlapping windows, sorted."""
    ordered = sorted(windows)
    out: list[tuple[datetime, datetime]] = []
    for start, end in ordered:
        if out and start <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], end))
        else:
            out.append((start, end))
    return out


def utc(*args: int) -> datetime:
    return datetime(*args, tzinfo=timezone.utc)


def hours(n: float) -> timedelta:
    return timedelta(hours=n)
