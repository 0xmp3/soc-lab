#!/usr/bin/env python3
"""Inspect the raw shape of the canarydash `events` table.

Written because a day-by-day breakdown reported zero Cowrie events across the whole
capture, which contradicts the dataset card (8.36 M Cowrie events, 428,996 sessions).
Something about the assumption "raw holds a Cowrie JSON record with eventid at the top
level" is wrong, and this is how to find out what.
"""

from __future__ import annotations

import sqlite3
import sys
from collections import Counter


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "canarydash-full.sqlite"
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    print("== columns ==")
    for row in conn.execute("PRAGMA table_info(events)"):
        print(f"  {row['name']:<10} {row['type']}")

    print("\n== era values ==")
    for row in conn.execute("SELECT era, count(*) AS n FROM events GROUP BY era"):
        print(f"  {str(row['era']):<24} {row['n']:>12,}")

    print("\n== logtype values (top 15) ==")
    for row in conn.execute(
        "SELECT logtype, count(*) AS n FROM events GROUP BY logtype ORDER BY n DESC LIMIT 15"
    ):
        print(f"  {str(row['logtype']):<24} {row['n']:>12,}")

    print("\n== sample rows, one per era ==")
    seen: set[str] = set()
    for row in conn.execute("SELECT era, ts, ip, logtype, raw FROM events LIMIT 200000"):
        era = str(row["era"])
        if era in seen:
            continue
        seen.add(era)
        raw = row["raw"] or ""
        print(f"\n-- era={era}  logtype={row['logtype']}  ip={row['ip']}")
        print(f"   raw[:400] = {raw[:400]!r}")

    print("\n== do any raw values contain an eventid key? ==")
    n_ev = conn.execute(
        "SELECT count(*) FROM events WHERE raw LIKE '%\"eventid\"%'"
    ).fetchone()[0]
    total = conn.execute("SELECT count(*) FROM events").fetchone()[0]
    print(f"  {n_ev:,} of {total:,} rows mention eventid in raw")

    print("\n== distinct eventid values found (top 15) ==")
    scores: Counter[str] = Counter()
    for row in conn.execute(
        "SELECT eventid, count(*) AS n FROM ("
        "  SELECT json_extract(raw, '$.eventid') AS eventid FROM events"
        ") WHERE eventid IS NOT NULL GROUP BY eventid ORDER BY n DESC LIMIT 15"
    ):
        scores[row["eventid"]] = row["n"]
    for eid, n in scores.most_common(15):
        print(f"  {eid:<40} {n:>12,}")
    if not scores:
        print("  (none — json_extract finds no eventid anywhere)")

    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
