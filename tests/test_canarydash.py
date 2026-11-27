"""Regression tests for the canarydash SQLite source.

These exist because the first version assumed `raw` held a Cowrie record with a top-level
`eventid`. It does not: Cowrie eventids were converted to numeric OpenCanary logtypes and
the payload moved under `logdata`, so every Cowrie row fell through to the OpenCanary branch
and 8.36 M events (84% of the capture) were silently mislabelled as port scans.

A fixture shaped like the real build catches that in milliseconds instead of after a
210,000-event replay.
"""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from soclab.sources.canarydash_sqlite import CanaryDashSource

SCHEMA = """
CREATE TABLE events (
    id TEXT, ts INTEGER, era TEXT, ip TEXT, logtype INTEGER, port INTEGER,
    usr TEXT, pwd TEXT, sess TEXT, raw TEXT
)
"""

TS_MS = 1760509417349  # 2026-10-15T06:23:37Z


def cowrie_raw(logtype: int, logdata: dict, **top) -> str:
    """A row shaped exactly like the real build: logtype at top level, payload in logdata."""
    doc = {
        "_id": "abc",
        "_era": "cowrie",
        "logtype": logtype,
        "node_id": "cowrie",
        "source": "cowrie",
        "session": "abb0704bb093",
        "proto": "ssh",
        "src_host": "172.58.210.229",
        "src_port": 38548,
        "dst_host": "10.0.0.4",
        "dst_port": 22,
        "utc_time": "2026-10-15 06:23:37.349391",
        "local_time": "2026-10-14 23:23:37.349391",
        "logdata": logdata,
    }
    doc.update(top)
    return json.dumps(doc)


def opencanary_raw(logtype: int) -> str:
    return json.dumps(
        {
            "_id": "def",
            "_era": "live opencanary",
            "logtype": logtype,
            "node_id": "opencanary",
            "src_host": "77.90.185.78",
            "src_port": 44123,
            "dst_host": "10.0.0.4",
            "dst_port": "3306",
            "utc_time": "2026-10-15 06:18:53.484518",
            "local_time": "2026-10-14 23:18:53.484518",
            "logdata": {"LEN": "44", "PROTO": "TCP"},
        }
    )


class TestCanaryDashSource(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = Path(self._tmp.name) / "canarydash.sqlite"
        conn = sqlite3.connect(self.path)
        conn.execute(SCHEMA)
        rows = [
            # Cowrie: connect, failed login, command, successful login
            ("a", TS_MS, "cowrie", "172.58.210.229", 30001, 22, None, None, "s1",
             cowrie_raw(30001, {"eventid": "cowrie.session.connect", "protocol": "ssh",
                                "message": "New connection"})),
            ("b", TS_MS + 1, "cowrie", "172.58.210.229", 30003, 23, None, None, "s1",
             cowrie_raw(30003, {"eventid": "cowrie.login.failed", "protocol": "telnet",
                                "username": "root", "password": "123456"},
                        proto="telnet", dst_port=23)),
            ("c", TS_MS + 2, "cowrie", "172.58.210.229", 30004, 22, None, None, "s1",
             cowrie_raw(30004, {"eventid": "cowrie.command.input", "protocol": "ssh",
                                "input": "uname -a", "message": "CMD: uname -a"})),
            ("d", TS_MS + 3, "cowrie", "172.58.210.229", 30002, 22, None, None, "s1",
             cowrie_raw(30002, {"eventid": "cowrie.login.success", "protocol": "ssh",
                                "username": "root", "password": "toor"})),
            # Cowrie row with no eventid in logdata: the logtype table must carry it.
            ("e", TS_MS + 4, "cowrie", "172.58.210.229", 30006, 22, None, None, "s1",
             cowrie_raw(30006, {"protocol": "telnet", "shasum": "a" * 64})),
            # OpenCanary: a port scan
            ("f", TS_MS + 5, "live opencanary", "77.90.185.78", 5001, 3306, None, None, "",
             opencanary_raw(5001)),
        ]
        conn.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
        conn.commit()
        conn.close()
        self.source = CanaryDashSource(self.path)

    def tearDown(self):
        self._tmp.cleanup()

    def test_every_row_produces_an_event(self):
        self.assertEqual(len(list(self.source.iter_events())), 6)

    def test_cowrie_rows_are_labelled_cowrie_not_opencanary(self):
        # The original bug in one assertion: 84% of the capture came back as opencanary.*
        events = [e for e in self.source.iter_events() if e.eventid.startswith("cowrie.")]
        self.assertEqual(len(events), 5)
        self.assertTrue(all(e.source == "cowrie" for e in events))

    def test_eventid_comes_from_logdata(self):
        e = next(e for e in self.source.iter_events() if e.eventid == "cowrie.login.failed")
        self.assertEqual(e.username, "root")
        self.assertEqual(e.password, "123456")
        self.assertEqual(e.protocol, "telnet")

    def test_source_ip_comes_from_src_host(self):
        e = next(iter(self.source.iter_events()))
        self.assertEqual(e.src_ip, "172.58.210.229")
        self.assertEqual(e.src_port, 38548)
        self.assertEqual(e.dst_port, 22)

    def test_command_from_logdata_input(self):
        e = next(e for e in self.source.iter_events() if e.eventid == "cowrie.command.input")
        self.assertEqual(e.command, "uname -a")
        self.assertTrue(e.is_login_failure is False)

    def test_logtype_table_is_the_fallback_for_missing_eventid(self):
        # Row "e" has no logdata.eventid; 30006 must resolve to file_download.
        download = next(
            e for e in self.source.iter_events() if e.eventid == "cowrie.session.file_download"
        )
        self.assertEqual(download.sha256, "a" * 64)

    def test_opencanary_rows_get_readable_actions(self):
        scan = next(e for e in self.source.iter_events() if e.source == "opencanary")
        self.assertEqual(scan.eventid, "opencanary.port.scan")
        self.assertEqual(scan.src_ip, "77.90.185.78")
        self.assertEqual(scan.dst_port, 3306)

    def test_events_are_in_time_order(self):
        timestamps = [e.ts for e in self.source.iter_events()]
        self.assertEqual(timestamps, sorted(timestamps))

    def test_login_success_is_detected(self):
        successes = [e for e in self.source.iter_events() if e.is_login_success]
        self.assertEqual(len(successes), 1)
        self.assertEqual(successes[0].username, "root")

    def test_missing_file_raises_with_the_fix_in_the_message(self):
        with self.assertRaises(FileNotFoundError) as ctx:
            CanaryDashSource("does-not-exist.sqlite")
        self.assertIn("zstd", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
