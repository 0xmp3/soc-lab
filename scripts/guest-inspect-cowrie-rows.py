#!/usr/bin/env python3
"""Look at rows where era='cowrie' specifically.

The generic sampler missed them: the capture opens with OpenCanary, so the first rows by
rowid are not Cowrie. And `json_extract(raw, '$.eventid')` returns NULL even though the
text contains "eventid" — which is the signature of double-encoded JSON.
"""

from __future__ import annotations

import json
import sqlite3
import sys


def describe(raw: str) -> str:
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return f"not JSON: {exc}"
    if isinstance(doc, str):
        return "TOP LEVEL IS A STRING (double-encoded); inner parses: " + describe(doc)
    if isinstance(doc, dict):
        keys = sorted(doc)[:12]
        return f"object, keys={keys}"
    if isinstance(doc, list):
        return f"array of {len(doc)}"
    return type(doc).__name__


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "canarydash-full.sqlite"
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    print("== raw shape by era (sampled) ==")
    for era in ("cowrie", "live opencanary", "pre-cowrie snapshot"):
        row = conn.execute(
            "SELECT raw, logtype, ip, sess FROM events WHERE era = ? LIMIT 1", (era,)
        ).fetchone()
        if row is None:
            print(f"\n{era}: no rows")
            continue
        print(f"\n-- era={era}  logtype={row['logtype']}  ip={row['ip']}  sess={row['sess']}")
        print(f"   shape: {describe(row['raw'])}")
        print(f"   raw[:300] = {row['raw'][:300]!r}")

    print("\n== how many cowrie rows parse as a top-level object? ==")
    good = bad = double = 0
    for row in conn.execute("SELECT raw FROM events WHERE era='cowrie' LIMIT 20000"):
        try:
            doc = json.loads(row["raw"])
        except json.JSONDecodeError:
            bad += 1
            continue
        if isinstance(doc, str):
            double += 1
        elif isinstance(doc, dict):
            good += 1
        else:
            bad += 1
    print(f"  object {good:,}   double-encoded {double:,}   unparseable {bad:,}")

    print("\n== logtype by era ==")
    for row in conn.execute(
        "SELECT era, logtype, count(*) AS n FROM events "
        "GROUP BY era, logtype ORDER BY era, n DESC LIMIT 20"
    ):
        print(f"  {row['era']:<22} {row['logtype']:<8} {row['n']:>12,}")

    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
