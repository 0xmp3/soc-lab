"""Wazuh sink — append JSON lines to a file the manager is already tailing.

Wazuh has no bulk ingest endpoint. The only replay path that keeps structure is
`logcollector` with a `<localfile>` block:

    <localfile>
      <log_format>json</log_format>
      <location>/var/ossec/logs/replay/cowrie.json</location>
    </localfile>

**The trap:** `logcollector` seeks to end-of-file when it starts monitoring a file, so
writing the capture and then restarting the manager ingests nothing. The file must be
appended to while the collector is already running — which is exactly what this sink does,
provided the manager is up first.

This sink is deliberately dumb: it appends and flushes. Rate control belongs to the clock,
not here.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..events import Event


class WazuhFileSink:
    name = "wazuh-file"

    def __init__(self, path: str | Path, *, flush_every: int = 1) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("a", encoding="utf-8", newline="\n")
        self._flush_every = max(1, flush_every)
        self._since_flush = 0
        self.count = 0

    def write(self, batch: list[Event]) -> int:
        for event in batch:
            # Wazuh's json log_format wants the record itself, not an ECS envelope, but
            # keeping the ECS shape means the same document works in both SIEMs.
            self._handle.write(json.dumps(event.to_ecs(), separators=(",", ":")))
            self._handle.write("\n")
            self.count += 1
            self._since_flush += 1
        if self._since_flush >= self._flush_every:
            self._handle.flush()
            self._since_flush = 0
        return len(batch)

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.flush()
            self._handle.close()
