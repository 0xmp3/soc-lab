"""Canonical event model and Cowrie parsing.

One event shape for every source, so the replay harness, the sinks and the eval never
need to know where a record came from. Cowrie's JSON log is the reference format; the
canarydash SQLite build stores the same records in a `raw` column.
"""

from __future__ import annotations

import gzip
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

# Cowrie event id -> (ECS event.category, outcome)
_EVENT_MAP: dict[str, tuple[str, str | None]] = {
    "cowrie.session.connect": ("network", None),
    "cowrie.session.closed": ("network", None),
    "cowrie.session.params": ("network", None),
    "cowrie.client.version": ("network", None),
    "cowrie.client.kex": ("network", None),
    "cowrie.client.size": ("network", None),
    "cowrie.client.var": ("network", None),
    "cowrie.client.fingerprint": ("network", None),
    "cowrie.login.success": ("authentication", "success"),
    "cowrie.login.failed": ("authentication", "failure"),
    "cowrie.command.input": ("process", None),
    "cowrie.command.success": ("process", "success"),
    "cowrie.command.failed": ("process", "failure"),
    "cowrie.session.file_download": ("file", "success"),
    "cowrie.session.file_download.failed": ("file", "failure"),
    "cowrie.session.file_upload": ("file", "success"),
    "cowrie.direct-tcpip.request": ("network", None),
    "cowrie.direct-tcpip.data": ("network", None),
}


def parse_ts(value: str | int | float) -> datetime:
    """Parse a Cowrie timestamp (ISO-8601 with Z) or a Unix epoch (s or ms)."""
    if isinstance(value, (int, float)):
        # canarydash stores Unix milliseconds; Cowrie itself uses seconds.
        seconds = value / 1000.0 if value > 1e11 else float(value)
        return datetime.fromtimestamp(seconds, tz=timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class Event:
    """A single honeypot record, normalised."""

    ts: datetime
    eventid: str
    src_ip: str
    source: str = "cowrie"
    session: str | None = None
    protocol: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    username: str | None = None
    password: str | None = None
    command: str | None = None
    message: str | None = None
    sensor: str | None = None
    url: str | None = None
    sha256: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, compare=False)

    # ---- derived -------------------------------------------------------

    @property
    def category(self) -> str:
        return _EVENT_MAP.get(self.eventid, ("network", None))[0]

    @property
    def outcome(self) -> str | None:
        return _EVENT_MAP.get(self.eventid, ("network", None))[1]

    @property
    def is_login_failure(self) -> bool:
        return self.eventid == "cowrie.login.failed"

    @property
    def is_login_success(self) -> bool:
        return self.eventid == "cowrie.login.success"

    # ---- serialisation -------------------------------------------------

    def to_ecs(self) -> dict[str, Any]:
        """Elastic Common Schema document, ready for a `_bulk` action line."""
        doc: dict[str, Any] = {
            "@timestamp": self.ts.isoformat().replace("+00:00", "Z"),
            "event": {
                "kind": "event",
                "category": [self.category],
                "action": self.eventid,
                "dataset": self.source,
                "module": "honeypot",
            },
            "source": {"ip": self.src_ip},
            "observer": {"type": "honeypot"},
            "honeypot": {"eventid": self.eventid},
        }
        if self.outcome:
            doc["event"]["outcome"] = self.outcome
        if self.session:
            doc["event"]["id"] = self.session
            doc["honeypot"]["session"] = self.session
        if self.protocol:
            doc["network"] = {"protocol": self.protocol}
        if self.src_port is not None:
            doc["source"]["port"] = self.src_port
        if self.dst_port is not None:
            doc.setdefault("destination", {})["port"] = self.dst_port
        if self.username:
            doc["user"] = {"name": self.username}
        if self.password:
            doc["honeypot"]["password"] = self.password
        if self.command:
            doc["process"] = {"command_line": self.command}
        if self.message:
            doc["message"] = self.message
        if self.sensor:
            doc["observer"]["name"] = self.sensor
        if self.url:
            doc["url"] = {"full": self.url}
        if self.sha256:
            doc["file"] = {"hash": {"sha256": self.sha256}}
        return doc

    def to_jsonl(self) -> str:
        return json.dumps(self.to_ecs(), separators=(",", ":"), ensure_ascii=False)


def event_from_cowrie(record: dict[str, Any], source: str = "cowrie") -> Event | None:
    """Build an Event from one Cowrie JSON record. Returns None if unusable."""
    eventid = record.get("eventid")
    src_ip = record.get("src_ip")
    ts_raw = record.get("timestamp")
    if not eventid or not src_ip or ts_raw is None:
        return None
    try:
        ts = parse_ts(ts_raw)
    except (ValueError, TypeError, OSError):
        return None

    def _int(key: str) -> int | None:
        value = record.get(key)
        try:
            return int(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    return Event(
        ts=ts,
        eventid=str(eventid),
        src_ip=str(src_ip),
        source=source,
        session=record.get("session"),
        protocol=record.get("protocol"),
        src_port=_int("src_port"),
        dst_port=_int("dst_port"),
        username=record.get("username"),
        password=record.get("password"),
        command=record.get("input") or record.get("command"),
        message=record.get("message"),
        sensor=record.get("sensor"),
        url=record.get("url"),
        sha256=record.get("shasum"),
        raw=record,
    )


def iter_cowrie_file(path: Path, source: str = "cowrie") -> Iterator[Event]:
    """Yield events from a cowrie.json file, plain or gzipped."""
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            event = event_from_cowrie(record, source=source)
            if event is not None:
                yield event
