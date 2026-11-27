"""Command-line entry points.

    python -m soclab.cli count  --source canarydash:data/canarydash-full.sqlite
    python -m soclab.cli replay --source canarydash:data/canarydash-full.sqlite \
                                --url https://127.0.0.1:9200 --creds /root/elastic-credentials.txt

Exists so the replay can run wherever the data lives. The lab runs it *inside* the guest, so
the capture never has to be unpacked on the host — the harness and the data stay on the same
side of the boundary, and only queries cross back.

A source is `<kind>:<arg>`:
    canarydash:<sqlite path>      the prebuilt canarydash SQLite build
    cowrie-json:<file or dir>     raw cowrie.json logs, plain or gzipped
    synthetic:<days>              generated traffic with ground truth

A sink is either `--url <cluster>` (Elastic) or `--out <file.ndjson>` (dry run).
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from .events import parse_ts
from .replay import replay
from .sinks.dryrun import DryRunSink
from .sinks.elastic_bulk import ElasticBulkSink
from .sources.canarydash_sqlite import CanaryDashSource
from .sources.cowrie_json import CowrieJsonSource
from .sources.synthetic import SyntheticSource


def parse_source(spec: str, since: str | None = None, until: str | None = None):
    kind, _, arg = spec.partition(":")
    if not arg:
        raise SystemExit(f"source must be <kind>:<arg>, got {spec!r}")
    if kind == "canarydash":
        # Push the window into SQL so a one-day replay does not scan the whole capture.
        return CanaryDashSource(
            arg,
            since=parse_ts(since) if since else None,
            until=parse_ts(until) if until else None,
        )
    if kind == "cowrie-json":
        return CowrieJsonSource(arg)
    if kind == "synthetic":
        return SyntheticSource(days=float(arg or 1))
    raise SystemExit(f"unknown source kind {kind!r} (canarydash, cowrie-json, synthetic)")


def read_creds(path: str) -> dict[str, str]:
    creds: dict[str, str] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith(" ") and "lab VM" not in line:
            key, _, value = line.partition(":")
            creds[key.strip()] = value.strip()
    return creds


def make_sink(args):
    if args.out:
        return DryRunSink(args.out)
    if not args.url:
        raise SystemExit("give --url <cluster> or --out <file.ndjson>")
    creds = read_creds(args.creds) if args.creds else {}
    user = args.user or creds.get("user")
    password = args.password or creds.get("password")
    ca = args.ca_cert or creds.get("ca_cert")
    return ElasticBulkSink(
        args.url,
        index=args.index,
        username=user,
        password=password,
        ca_cert=ca if ca and Path(ca).exists() else None,
        verify_hostname=args.verify_hostname,
    )


def cmd_count(args) -> int:
    source = parse_source(args.source)
    started = time.perf_counter()
    total = 0
    first = last = None
    for event in source.iter_events():
        total += 1
        if first is None:
            first = event.ts
        last = event.ts
        if total % 500_000 == 0:
            print(f"  {total:,} events ({event.ts.isoformat()})", flush=True)
    elapsed = time.perf_counter() - started
    print(f"source:    {args.source}")
    print(f"events:    {total:,}")
    print(f"span:      {first.isoformat() if first else '-'} -> {last.isoformat() if last else '-'}")
    rate = f"{total / max(elapsed, 1e-9):,.0f} events/s" if elapsed >= 0.01 else "too fast to time"
    print(f"read in:   {elapsed:.3f}s ({rate})")
    return 0


def cmd_replay(args) -> int:
    source = parse_source(args.source, args.since, args.until)
    sink = make_sink(args)

    if isinstance(sink, ElasticBulkSink):
        sink.ensure_index()
        print(f"index:     {args.index} at {args.url}", flush=True)
    else:
        print(f"out:       {args.out}", flush=True)

    # Progress needs its own clock: Statistics.wall_seconds is only finalised when the
    # replay returns, so reading it mid-run reports an absurd rate.
    began_at = time.perf_counter()
    last_report = [began_at]

    def progress(stats) -> None:
        now = time.perf_counter()
        if now - last_report[0] < 5:
            return
        last_report[0] = now
        rate = stats.events / max(now - began_at, 1e-9)
        print(
            f"  {stats.events:,} events, {stats.batches:,} batches, {rate:,.0f}/s",
            flush=True,
        )

    stats = replay(
        source,
        sink,
        speed=args.speed,
        batch_size=args.batch,
        limit=args.limit or None,
        start_after=parse_ts(args.since) if args.since else None,
        stop_at=parse_ts(args.until) if args.until else None,
        progress=progress,
    )
    print()
    for key, value in stats.as_dict().items():
        print(f"{key + ':':<20} {value}")
    if not stats.timing_is_meaningful:
        print()
        print("note: under 10 ms — too short a sample for the throughput figures to mean much.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="soclab", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_count = sub.add_parser("count", help="count and span a source without indexing")
    p_count.add_argument("--source", required=True)
    p_count.set_defaults(func=cmd_count)

    p_replay = sub.add_parser("replay", help="push a source into a sink")
    p_replay.add_argument("--source", required=True)
    p_replay.add_argument("--url", help="Elastic cluster, e.g. https://127.0.0.1:9200")
    p_replay.add_argument("--out", help="write NDJSON here instead of to Elastic")
    p_replay.add_argument("--index", default="cowrie")
    p_replay.add_argument("--creds", help="credentials file (user/password/ca_cert lines)")
    p_replay.add_argument("--user")
    p_replay.add_argument("--password")
    p_replay.add_argument("--ca-cert")
    p_replay.add_argument("--verify-hostname", action="store_true")
    p_replay.add_argument("--speed", type=float, default=0.0,
                          help="0 = as fast as possible, 60 = 60x realtime")
    p_replay.add_argument("--batch", type=int, default=500)
    p_replay.add_argument("--limit", type=int, default=0, help="0 = all")
    p_replay.add_argument("--since", help="skip events at or before this time (ISO-8601)")
    p_replay.add_argument("--until", help="stop after this time (ISO-8601)")
    p_replay.set_defaults(func=cmd_replay)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
