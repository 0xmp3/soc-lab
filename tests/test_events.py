"""Event parsing and ECS mapping."""

from __future__ import annotations

import gzip
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from soclab.events import Event, event_from_cowrie, iter_cowrie_file, parse_ts


class TestParseTs(unittest.TestCase):
    def test_iso_with_z(self):
        ts = parse_ts("2026-10-15T10:00:00.123456Z")
        self.assertEqual(ts.tzinfo, timezone.utc)
        self.assertEqual(ts.year, 2026)
        self.assertEqual(ts.microsecond, 123456)

    def test_epoch_seconds(self):
        ts = parse_ts(1760522400)
        self.assertEqual(ts.year, 2025)

    def test_epoch_milliseconds(self):
        # canarydash stores Unix ms; the same instant must come out either way.
        seconds = parse_ts(1760522400)
        millis = parse_ts(1760522400000)
        self.assertEqual(seconds, millis)

    def test_naive_iso_is_assumed_utc(self):
        self.assertEqual(parse_ts("2026-10-15T10:00:00").tzinfo, timezone.utc)


class TestCowrieRecord(unittest.TestCase):
    RECORD = {
        "eventid": "cowrie.login.failed",
        "src_ip": "203.0.113.9",
        "session": "abc123",
        "timestamp": "2026-10-15T10:00:00.000000Z",
        "message": "login attempt [root/123456] failed",
        "username": "root",
        "password": "123456",
        "sensor": "hp-1",
    }

    def test_parses(self):
        event = event_from_cowrie(self.RECORD)
        assert event is not None
        self.assertEqual(event.src_ip, "203.0.113.9")
        self.assertEqual(event.username, "root")
        self.assertTrue(event.is_login_failure)
        self.assertEqual(event.category, "authentication")
        self.assertEqual(event.outcome, "failure")

    def test_missing_required_fields_returns_none(self):
        self.assertIsNone(event_from_cowrie({"eventid": "cowrie.login.failed"}))
        self.assertIsNone(event_from_cowrie({"src_ip": "1.2.3.4"}))

    def test_bad_timestamp_returns_none(self):
        record = dict(self.RECORD, timestamp="not-a-date")
        self.assertIsNone(event_from_cowrie(record))

    def test_ecs_mapping(self):
        event = event_from_cowrie(self.RECORD)
        doc = event.to_ecs()
        self.assertEqual(doc["source"]["ip"], "203.0.113.9")
        self.assertEqual(doc["event"]["action"], "cowrie.login.failed")
        self.assertEqual(doc["event"]["outcome"], "failure")
        self.assertEqual(doc["user"]["name"], "root")
        self.assertEqual(doc["observer"]["name"], "hp-1")
        self.assertTrue(doc["@timestamp"].endswith("Z"))

    def test_command_and_download_fields(self):
        record = {
            "eventid": "cowrie.session.file_download",
            "src_ip": "203.0.113.9",
            "timestamp": "2026-10-15T10:00:00Z",
            "url": "http://198.51.100.9/x.sh",
            "shasum": "a" * 64,
        }
        doc = event_from_cowrie(record).to_ecs()
        self.assertEqual(doc["url"]["full"], "http://198.51.100.9/x.sh")
        self.assertEqual(doc["file"]["hash"]["sha256"], "a" * 64)
        self.assertEqual(doc["event"]["category"], ["file"])


class TestCowrieFile(unittest.TestCase):
    def test_reads_plain_and_gzip(self):
        lines = [
            json.dumps(
                {
                    "eventid": "cowrie.session.connect",
                    "src_ip": "203.0.113.1",
                    "timestamp": f"2026-10-15T10:00:0{i}Z",
                }
            )
            for i in range(3)
        ]
        payload = "\n".join(lines) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            plain = Path(tmp) / "cowrie.json"
            plain.write_text(payload, encoding="utf-8")
            gzipped = Path(tmp) / "cowrie.json.1.gz"
            with gzip.open(gzipped, "wt", encoding="utf-8") as handle:
                handle.write(payload)

            self.assertEqual(len(list(iter_cowrie_file(plain))), 3)
            self.assertEqual(len(list(iter_cowrie_file(gzipped))), 3)

    def test_skips_malformed_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cowrie.json"
            path.write_text(
                '{"eventid":"cowrie.session.connect","src_ip":"1.2.3.4",'
                '"timestamp":"2026-10-15T10:00:00Z"}\n'
                "not json at all\n"
                "\n",
                encoding="utf-8",
            )
            self.assertEqual(len(list(iter_cowrie_file(path))), 1)


if __name__ == "__main__":
    unittest.main()
