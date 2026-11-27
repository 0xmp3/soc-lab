"""The canarydash prebuilt SQLite build.

Schema:

    events(id, ts, era, ip, logtype, port, usr, pwd, sess, raw)
    geo(ip, info)
    meta(k, v)

**The trap, and it cost a full analysis cycle before it was noticed:**

`raw` is *not* a Cowrie record. The build converted Cowrie's JSON into OpenCanary's shape,
mapping each Cowrie `eventid` onto a made-up numeric `logtype` (30001-30016, 30099) and
hiding the original payload under `logdata`. So:

  * there is no top-level `eventid` - it is `raw.logdata.eventid`
  * there is no `src_ip` - it is `raw.src_host` (the `ip` column agrees)
  * there is no `timestamp` - use the `ts` column (Unix ms, UTC)

A parser that assumes the Cowrie shape finds nothing, and if it falls back to the columns it
silently relabels 8.36 M Cowrie events as OpenCanary port scans. That is 84% of the capture
reported as the wrong thing - which is exactly what the first version of this module did, and
what the first slice recorded before it was caught.

`docs/GLOSSARY.md` in the canarydash repo documents the mapping; this module encodes it.

Coverage in the 7.3 GB build, verified 2026-11-18:

    cowrie                 8,362,990   sessions 428,996 | logins ok 389,148 | failed 9,503
    live opencanary        1,534,137   port scans, VNC/Redis/MySQL/RDP probes
    pre-cowrie snapshot        2,309   OpenCanary before Cowrie was installed

Note the login ratio: successes outnumber failures 40:1, because this is mostly Telnet bots
arriving with working default credentials rather than SSH brute force.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from ..events import Event, parse_ts

_QUERY = """
SELECT ts, era, ip, logtype, port, usr, pwd, sess, raw
FROM events{where}
ORDER BY ts
"""

# canarydash's made-up codes, from docs/GLOSSARY.md. `logdata.eventid` is usually present
# too; this is the fallback for rows where it is not.
_LOGTTYPE_TO_EVENTID: dict[int, str] = {
    30001: "cowrie.session.connect",
    30002: "cowrie.login.success",
    30003: "cowrie.login.failed",
    30004: "cowrie.command.input",
    30005: "cowrie.command.failed",
    30006: "cowrie.session.file_download",
    30007: "cowrie.session.file_upload",
    30008: "cowrie.client.version",
    30009: "cowrie.client.kex",
    30010: "cowrie.session.closed",
    30011: "cowrie.direct-tcpip.request",
    30012: "cowrie.client.size",
    30013: "cowrie.log.closed",
    30014: "cowrie.client.fingerprint",
    30015: "cowrie.session.params",
    30016: "cowrie.client.var",
    30099: "cowrie.other",
}

# Stock OpenCanary codes, so non-Cowrie rows get a readable action instead of a number.
_OPENCANARY_NAMES: dict[int, str] = {
    1001: "startup",
    2000: "ftp.login",
    3000: "http.request",
    3001: "http.login",
    4000: "ssh.connect",
    4001: "ssh.version",
    4002: "ssh.login",
    5001: "port.scan",
    6001: "telnet.login",
    8001: "mysql.login",
    10001: "tftp.request",
    11001: "ntp.request",
    12001: "vnc.connect",
    13001: "snmp.request",
    14001: "rdp.connect",
    15001: "sip.request",
    17001: "redis.command",
}


def _as_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


class CanaryDashSource:
    def __init__(
        self,
        db_path: str | Path,
        name: str = "canarydash",
        *,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> None:
        self.path = Path(db_path)
        self.name = name
        self.since = since
        self.until = until
        if not self.path.exists():
            raise FileNotFoundError(
                f"{self.path} not found. Download canarydash-full.sqlite.zst from "
                "https://huggingface.co/datasets/Ungleicch/canarydash-honeypot and "
                "decompress with: zstd -d --long=27 canarydash-full.sqlite.zst -o "
                "canarydash-full.sqlite"
            )

    def _query(self) -> str:
        """Push the time bounds into SQL.

        Without this a one-day window still scans all 9.9 M rows, which is 97 seconds of
        work before the first event is indexed. `ts` is Unix milliseconds, so the bounds go
        in as integers and the index on ts (if present) can do its job.
        """
        clauses: list[str] = []
        if self.since is not None:
            clauses.append(f"ts >= {int(self.since.timestamp() * 1000)}")
        if self.until is not None:
            clauses.append(f"ts <= {int(self.until.timestamp() * 1000)}")
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        return _QUERY.format(where=where)

    def iter_events(self) -> Iterator[Event]:
        conn = sqlite3.connect(f"file:{self.path}?mode=ro", uri=True)
        try:
            conn.row_factory = sqlite3.Row
            for row in conn.execute(self._query()):
                event = self._row_to_event(row)
                if event is not None:
                    yield event
        finally:
            conn.close()

    # ---- row mapping ---------------------------------------------------

    def _row_to_event(self, row: sqlite3.Row) -> Event | None:
        if row["ts"] is None:
            return None
        try:
            ts = parse_ts(row["ts"])
        except (ValueError, TypeError, OSError):
            return None

        raw: dict[str, Any] = {}
        if row["raw"]:
            try:
                parsed = json.loads(row["raw"])
                if isinstance(parsed, dict):
                    raw = parsed
            except (json.JSONDecodeError, TypeError):
                pass

        if (row["era"] or "").strip() == "cowrie":
            return self._cowrie_event(row, raw, ts)
        return self._opencanary_event(row, raw, ts)

    def _cowrie_event(self, row: sqlite3.Row, raw: dict, ts) -> Event:
        logdata = raw.get("logdata")
        if not isinstance(logdata, dict):
            logdata = {}
        logtype = _as_int(row["logtype"])
        eventid = (
            logdata.get("eventid")
            or _LOGTTYPE_TO_EVENTID.get(logtype if logtype is not None else -1)
            or "cowrie.unknown"
        )
        return Event(
            ts=ts,
            eventid=str(eventid),
            src_ip=str(raw.get("src_host") or row["ip"] or ""),
            source="cowrie",
            session=raw.get("session") or row["sess"],
            # logdata.protocol is the per-event truth from Cowrie; the top-level `proto` is
            # set by the converter. In this build they always agree (verified on 50,000
            # rows), but prefer the event-level field.
            protocol=logdata.get("protocol") or raw.get("proto"),
            src_port=_as_int(raw.get("src_port")),
            dst_port=_as_int(raw.get("dst_port")) or _as_int(row["port"]),
            username=logdata.get("username") or row["usr"],
            password=logdata.get("password") or row["pwd"],
            command=logdata.get("input"),
            message=logdata.get("message"),
            sensor=raw.get("node_id"),
            url=logdata.get("url"),
            sha256=logdata.get("shasum"),
            raw=raw,
        )

    def _opencanary_event(self, row: sqlite3.Row, raw: dict, ts) -> Event:
        logtype = _as_int(row["logtype"])
        name = _OPENCANARY_NAMES.get(
            logtype if logtype is not None else -1,
            f"logtype{logtype}" if logtype is not None else "unknown",
        )
        logdata = raw.get("logdata")
        if not isinstance(logdata, dict):
            logdata = {}
        return Event(
            ts=ts,
            eventid=f"opencanary.{name}",
            src_ip=str(raw.get("src_host") or row["ip"] or ""),
            source="opencanary",
            src_port=_as_int(raw.get("src_port")),
            dst_port=_as_int(raw.get("dst_port")) or _as_int(row["port"]),
            username=logdata.get("USERNAME") or row["usr"],
            password=logdata.get("PASSWORD") or row["pwd"],
            message=name,
            sensor=raw.get("node_id"),
            raw=raw,
        )
