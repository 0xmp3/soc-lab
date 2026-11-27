"""Event sources. A source is anything that yields Events in time order."""

from __future__ import annotations

from typing import Iterator, Protocol, runtime_checkable

from ..events import Event


@runtime_checkable
class EventSource(Protocol):
    """Yields events in ascending timestamp order.

    A live honeypot would be another implementation of this protocol — that is the whole
    point of the abstraction: swapping replay for live is a new class, not a rewrite.
    """

    name: str

    def iter_events(self) -> Iterator[Event]: ...


__all__ = ["EventSource"]
