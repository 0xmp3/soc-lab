"""Cowrie JSON log files, plain or gzipped.

This is the format the canarydash GitHub repo ships raw (`data/vm/opt/cowrie/cowrie/var/
log/cowrie/cowrie.json.*.gz`) and the format the Zenodo COW160x4 `data_all.zip` unpacks to.
"""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

from ..events import Event, iter_cowrie_file


class CowrieJsonSource:
    """Reads one file, or every cowrie.json* under a directory, in time order."""

    def __init__(self, path: str | Path, name: str = "cowrie") -> None:
        self.path = Path(path)
        self.name = name
        if not self.path.exists():
            raise FileNotFoundError(
                f"{self.path} not found. Datasets land in ./data — see docs/DATASETS.md."
            )

    def _files(self) -> list[Path]:
        if self.path.is_file():
            return [self.path]
        files = sorted(
            p
            for p in self.path.rglob("cowrie.json*")
            if p.is_file() and not p.name.endswith(".part")
        )
        if not files:
            raise FileNotFoundError(f"no cowrie.json* files under {self.path}")
        return files

    def iter_events(self) -> Iterator[Event]:
        # Files are per-day and already ordered; a full sort would need the whole capture
        # in memory, which is the thing this harness exists to avoid.
        for path in self._files():
            yield from iter_cowrie_file(path, source=self.name)
