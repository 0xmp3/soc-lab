"""Sinks. A sink takes a batch of events and puts them somewhere."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from ..events import Event


@runtime_checkable
class Sink(Protocol):
    name: str

    def write(self, batch: list[Event]) -> int:
        """Write a batch, return the number of events accepted."""
        ...

    def close(self) -> None: ...


__all__ = ["Sink"]
