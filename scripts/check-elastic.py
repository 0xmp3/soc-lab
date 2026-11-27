#!/usr/bin/env python3
"""Prove the harness talks to a real Elasticsearch.

    py -3.12 scripts/check-elastic.py --url https://192.168.183.138:9200

Uses the repo's own sink and executor — not curl — so a pass means the code that will run
against the lab actually works: ECS mapping, `_bulk` batching, TLS against Elastic's
self-signed CA, and ES|QL queries in the shape the guardrail allows.

Credentials come from data/vm/elastic-credentials.txt, written by provision-elastic.sh.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from soclab.agent.executor import ElasticExecutor  # noqa: E402
from soclab.replay import replay  # noqa: E402
from soclab.sinks.elastic_bulk import ElasticBulkSink  # noqa: E402
from soclab.sources.synthetic import SyntheticSource  # noqa: E402

CREDS = Path("data/vm/elastic-credentials.txt")
CA = Path("data/vm/http_ca.crt")


def read_creds(path: Path) -> dict[str, str]:
    creds: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith(" ") and "lab VM" not in line:
            key, _, value = line.partition(":")
            creds[key.strip()] = value.strip()
    return creds


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="cluster URL as seen from this host")
    parser.add_argument("--index", default="cowrie")
    parser.add_argument("--limit", type=int, default=2000)
    parser.add_argument(
        "--verify-hostname",
        action="store_true",
        help="require the leaf certificate to match the host. Off by default because "
        "Elastic mints it for the address at install time, and switching to host-only "
        "changes that address. Chain verification against the pinned CA stays on either way.",
    )
    args = parser.parse_args()

    if not CREDS.exists():
        sys.exit(f"missing {CREDS} — run scripts/provision-elastic.sh in the guest first")
    creds = read_creds(CREDS)
    url = args.url or creds["url"]
    user = creds.get("user", "elastic")
    password = creds["password"]

    print(f"cluster: {url}")
    print(f"ca:      {CA}  (exists: {CA.exists()})")

    sink = ElasticBulkSink(
        url,
        index=args.index,
        username=user,
        password=password,
        ca_cert=str(CA) if CA.exists() else None,
        verify_hostname=args.verify_hostname,
    )
    sink.ensure_index()
    print(f"index:   {args.index} (created or already present)")

    source = SyntheticSource(seed=1337, days=1.0)
    started = time.monotonic()
    stats = replay(source, sink, batch_size=500, limit=args.limit)
    elapsed = time.monotonic() - started
    print(f"replay:  {stats.events} events in {elapsed:.2f}s "
          f"({stats.events / elapsed:,.0f} events/s)")

    executor = ElasticExecutor(
        url, username=user, password=password,
        ca_cert=str(CA) if CA.exists() else None,
        verify_hostname=args.verify_hostname,
    )

    # Give the index a moment to become searchable — the harness will need the same wait
    # before an agent queries a freshly replayed window.
    print("refresh: waiting for the index ...")
    for _ in range(20):
        probe = executor.run(f"FROM {args.index} | STATS c = count()")
        if probe.ok and probe.rows and probe.rows[0][0] >= stats.events:
            break
        time.sleep(1)

    checks = [
        ("total documents", f"FROM {args.index} | STATS c = count()"),
        (
            "top brute-force sources",
            f"FROM {args.index} | WHERE event.action == \"cowrie.login.failed\" "
            "| STATS attempts = count() BY source.ip | SORT attempts DESC | LIMIT 5",
        ),
        (
            "most-tried usernames",
            f"FROM {args.index} | WHERE event.action == \"cowrie.login.failed\" "
            "| STATS n = count() BY user.name | SORT n DESC | LIMIT 5",
        ),
        (
            "event mix",
            f"FROM {args.index} | STATS n = count() BY event.action | SORT n DESC | LIMIT 6",
        ),
    ]

    failures = 0
    for title, query in checks:
        result = executor.run(query)
        print(f"\n-- {title}")
        if not result.ok:
            failures += 1
            print(f"   FAILED: {result.error}")
            continue
        print("   " + " | ".join(result.columns))
        for row in result.rows[:5]:
            print("   " + " | ".join("" if v is None else str(v) for v in row))
        print(f"   ({result.row_count} rows, {result.took_ms:.0f} ms)")

    print()
    if failures:
        print(f"FAILED: {failures} of {len(checks)} queries")
        return 1
    print(f"OK: {stats.events} events indexed and {len(checks)} ES|QL queries answered")
    return 0


if __name__ == "__main__":
    sys.exit(main())
