#!/usr/bin/env python3
"""Daily mix of the canarydash capture: which days actually have Cowrie SSH activity.

Run inside the guest, where the 7.3 GB SQLite lives:

    python3 day-mix.py /home/soclab/canarydash-full.sqlite

Answers a question the dataset card does not: the capture leads with OpenCanary
port-scanning noise, and the SSH story only exists on the days Cowrie logged sessions.
"""

from __future__ import annotations

import sqlite3
import sys

# Use the `era` column, not json_extract(raw,'$.eventid'): the build converted Cowrie
# eventids into numeric logtypes, so there is no eventid at the top of raw to extract.
DAY_SQL = """
SELECT date(ts/1000, 'unixepoch') AS day,
       SUM(CASE WHEN era = 'cowrie' THEN 1 ELSE 0 END) AS cowrie,
       SUM(CASE WHEN era = 'live opencanary' THEN 1 ELSE 0 END) AS opencanary,
       SUM(CASE WHEN era = 'cowrie' AND logtype = 30001 THEN 1 ELSE 0 END) AS sessions,
       SUM(CASE WHEN era = 'cowrie' AND logtype = 30003 THEN 1 ELSE 0 END) AS failed,
       SUM(CASE WHEN era = 'cowrie' AND logtype = 30002 THEN 1 ELSE 0 END) AS success,
       SUM(CASE WHEN era = 'cowrie' AND logtype = 30004 THEN 1 ELSE 0 END) AS commands
FROM events
GROUP BY day
ORDER BY day
"""


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "canarydash-full.sqlite"
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    header = ("day", "cowrie", "opencanary", "sessions", "failed", "success", "commands")
    print(f"{header[0]:<12}" + "".join(f"{h:>12}" for h in header[1:]))
    print("-" * 84)
    for row in conn.execute(DAY_SQL):
        day, cow, can, sess, failed, success, commands = row
        print(
            f"{day:<12}{cow:>12,}{can:>12,}{sess:>12,}"
            f"{failed:>12,}{success:>12,}{commands:>12,}"
        )
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
