"""soc-lab: a local, isolated, replayable SIEM lab.

Nothing here talks to a cloud service. The only network calls are to a SIEM on the
host-only lab network and a model on loopback.
"""

__version__ = "0.1.0"

from .events import Event, event_from_cowrie, iter_cowrie_file, parse_ts
from .labels import Campaign, LabelSet
from .replay import ReplayStats, replay, replay_to_file

__all__ = [
    "Event",
    "event_from_cowrie",
    "iter_cowrie_file",
    "parse_ts",
    "Campaign",
    "LabelSet",
    "ReplayStats",
    "replay",
    "replay_to_file",
]
