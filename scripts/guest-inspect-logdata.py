#!/usr/bin/env python3
"""What does `logdata` hold per Cowrie-derived logtype?

The canarydash build maps Cowrie eventids to made-up OpenCanary logtypes (30001-30016,
30099) and keeps the payload under `logdata`. This dumps a real sample per code so the
parser can be written against the data instead of against a guess.
"""

from __future__ import annotations

import json
import sqlite3
import sys

# From docs/GLOSSARY.md in the canarydash repo.
NAMES = {
    30001: "cowrie.session.connect",
    30002: "cowrie.login.success",
    30003: "cowrie.login.failed",
    30004: "cowrie.command.input",
    30005: "cowrie.command.failed",
    30006: "cowrie.session.file_download",
    30007: "cowrie.session.file_upload",
    30008: "cowrie.client.version",
    30009: "cowrie.client.kex",
    30010: "cowrie.session.closed",
    30011: "cowrie.direct-tcpip.request",
    30012: "cowrie.client.size",
    30013: "cowrie.log.closed",
    30014: "cowrie.client.fingerprint",
    30015: "cowrie.session.params",
    30016: "cowrie.client.var",
    30099: "cowrie.other",
}


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "canarydash-full.sqlite"
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row

    for code in sorted(NAMES):
        row = conn.execute(
            "SELECT raw FROM events WHERE era='cowrie' AND logtype=? LIMIT 1", (code,)
        ).fetchone()
        if row is None:
            print(f"\n{code} {NAMES[code]:<36} (no rows)")
            continue
        doc = json.loads(row["raw"])
        logdata = doc.get("logdata")
        print(f"\n{code} {NAMES[code]:<36} n={conn.execute('SELECT count(*) FROM events WHERE era=%s' % repr('cowrie') + ' AND logtype=' + str(code)).fetchone()[0]:,}")
        print(f"  top-level keys : {sorted(doc)}")
        print(f"  logdata        : {json.dumps(logdata)[:300] if logdata is not None else None}")

    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
