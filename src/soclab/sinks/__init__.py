"""Sinks."""

from .base import Sink
from .dryrun import DryRunSink
from .elastic_bulk import ElasticBulkSink
from .wazuh_file import WazuhFileSink

__all__ = ["Sink", "DryRunSink", "ElasticBulkSink", "WazuhFileSink"]
