"""Write NDJSON to disk instead of to a SIEM.

This is the stub ingest endpoint: it exercises the whole pipeline — source, clock, batching,
serialisation — with no Elastic instance, no VM and no network. It is also the artefact you
diff when you want to prove a replay is deterministic.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..events import Event


class DryRunSink:
    name = "dryrun"

    def __init__(self, out_path: str | Path) -> None:
        self.path = Path(out_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("w", encoding="utf-8", newline="\n")
        self.count = 0
        self.first_ts = None
        self.last_ts = None

    def write(self, batch: list[Event]) -> int:
        for event in batch:
            self._handle.write(event.to_jsonl())
            self._handle.write("\n")
            self.count += 1
            if self.first_ts is None:
                self.first_ts = event.ts
            self.last_ts = event.ts
        return len(batch)

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.close()
        manifest = {
            "sink": self.name,
            "path": str(self.path),
            "events": self.count,
            "first_ts": self.first_ts.isoformat() if self.first_ts else None,
            "last_ts": self.last_ts.isoformat() if self.last_ts else None,
        }
        self.path.with_suffix(self.path.suffix + ".manifest.json").write_text(
            json.dumps(manifest, indent=2), encoding="utf-8"
        )
