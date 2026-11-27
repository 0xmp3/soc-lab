#!/usr/bin/env python3
"""Slice 1 output: what 24 hours of SSH attacks actually looks like.

    py -3.12 scripts/slice1-report.py --url https://192.168.7.128:9200

Runs a battery of ES|QL queries through the repo's own executor — the same path the agent
will use — and prints a markdown report.

Source IPs are hashed by default. Attacker addresses are personal information under the
Privacy Act, and this report exists to be published; `--hash-ips salt` keeps the salt, and
`--no-hash-ips` shows the raw addresses for local analysis only.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from soclab.agent.executor import ElasticExecutor  # noqa: E402

CREDS = Path("data/vm/elastic-credentials.txt")
CA = Path("data/vm/http_ca.crt")

QUERIES: list[tuple[str, str]] = [
    ("Total events", "FROM {i} {base} | STATS events = count()"),
    (
        "Distinct source addresses",
        "FROM {i} {base} | STATS sources = count_distinct(source.ip)",
    ),
    (
        "Protocol split (sessions)",
        'FROM {i} {base} | WHERE event.action == "cowrie.session.connect" '
        "| STATS sessions = count() BY network.protocol | SORT sessions DESC",
    ),
    (
        "Event mix",
        "FROM {i} {base} | STATS n = count() BY event.action | SORT n DESC | LIMIT 10",
    ),
    (
        "Top sources by volume",
        "FROM {i} {base} | STATS n = count() BY source.ip | SORT n DESC | LIMIT 10",
    ),
    (
        "Most-tried usernames",
        'FROM {i} {base} | WHERE event.action == "cowrie.login.failed" '
        "| STATS attempts = count() BY user.name | SORT attempts DESC | LIMIT 10",
    ),
    (
        "Most-tried passwords",
        'FROM {i} {base} | WHERE event.action == "cowrie.login.failed" '
        "| STATS attempts = count() BY honeypot.password | SORT attempts DESC | LIMIT 10",
    ),
    (
        "Successful logins",
        'FROM {i} {base} | WHERE event.action == "cowrie.login.success" | STATS n = count()',
    ),
    (
        "Commands executed",
        'FROM {i} {base} | WHERE event.action == "cowrie.command.input" '
        "| STATS n = count() BY process.command_line | SORT n DESC | LIMIT 10",
    ),
    (
        "Hourly volume",
        "FROM {i} {base} | EVAL hour = date_trunc(1 hour, @timestamp) "
        "| STATS n = count() BY hour | SORT hour",
    ),
]


def read_creds(path: Path) -> dict[str, str]:
    creds: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith(" ") and "lab VM" not in line:
            key, _, value = line.partition(":")
            creds[key.strip()] = value.strip()
    return creds


def hasher(salt: str):
    def _hash(value: Any) -> str:
        digest = hashlib.sha256(f"{salt}{value}".encode()).hexdigest()
        return f"ip_{digest[:12]}"

    return _hash


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="cluster URL as seen from this host")
    parser.add_argument("--index", default="cowrie")
    parser.add_argument(
        "--hash-ips",
        nargs="?",
        const="soc-lab-2026",
        default="soc-lab-2026",
        help="salt for hashing source addresses (default: on)",
    )
    parser.add_argument("--no-hash-ips", action="store_true")
    parser.add_argument("--out", help="write the markdown here as well")
    parser.add_argument(
        "--cowrie-only",
        action="store_true",
        help="filter to event.dataset == 'cowrie', dropping OpenCanary port-scan noise",
    )
    args = parser.parse_args()

    creds = read_creds(CREDS)
    url = args.url or creds["url"]
    executor = ElasticExecutor(
        url,
        username=creds.get("user", "elastic"),
        password=creds["password"],
        ca_cert=str(CA) if CA.exists() else None,
        verify_hostname=False,
    )
    anonymise = hasher(args.hash_ips) if not args.no_hash_ips else None
    base = '| WHERE event.dataset == "cowrie"' if args.cowrie_only else ""

    lines: list[str] = []
    lines.append("# 24 hours of SSH and Telnet attacks\n")
    lines.append(f"Index `{args.index}`, queried over ES|QL.\n")

    failures = 0
    for title, template in QUERIES:
        result = executor.run(template.format(i=args.index, base=base))
        lines.append(f"## {title}\n")
        if not result.ok:
            failures += 1
            lines.append(f"_query failed_: `{result.error}`\n")
            continue
        if not result.rows:
            lines.append("_no rows_\n")
            continue

        # Column order from ES|QL is not always the order written; label by name.
        cols = result.columns
        lines.append("| " + " | ".join(cols) + " |")
        lines.append("|" + "|".join("---" for _ in cols) + "|")
        for row in result.rows:
            cells = []
            for name, value in zip(cols, row):
                if value is None:
                    cells.append("")
                elif name == "source.ip" and anonymise:
                    cells.append(anonymise(value))
                elif name == "hour":
                    cells.append(str(value)[:16].replace("T", " "))
                elif isinstance(value, float):
                    cells.append(f"{value:,.0f}")
                else:
                    cells.append(str(value).replace("|", "\\|"))
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")

    if anonymise:
        lines.append(
            "\n---\n\nSource addresses are SHA-256 hashed with a fixed salt "
            f"(`{args.hash_ips}`); the same address maps to the same label across tables.\n"
        )

    markdown = "\n".join(lines)
    print(markdown)
    if args.out:
        Path(args.out).write_text(markdown, encoding="utf-8")
        print(f"\nwritten to {args.out}", file=sys.stderr)

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
