"""The four numbers, and the detector that feeds them."""

from __future__ import annotations

import unittest
from datetime import datetime, timedelta, timezone

from soclab.detect import COMMON_PASSWORDS, Detector
from soclab.eval.metrics import (
    CostResult,
    Finding,
    QueryAttempt,
    false_positives,
    query_validity,
    recall,
)
from soclab.labels import Campaign, LabelSet
from soclab.sources.synthetic import SyntheticSource

T0 = datetime(2026, 10, 15, 12, 0, tzinfo=timezone.utc)


def campaign(**kwargs) -> Campaign:
    defaults = dict(
        id="c1",
        kind="ssh-bruteforce",
        start=T0,
        end=T0 + timedelta(minutes=10),
        src_ips=["203.0.113.5"],
        expected_detection="ssh-bruteforce-burst",
    )
    defaults.update(kwargs)
    return Campaign(**defaults)


class TestRecall(unittest.TestCase):
    def test_detected(self):
        finding = Finding(
            id="f1",
            title="bf",
            detection="ssh-bruteforce-burst",
            start=T0,
            end=T0 + timedelta(minutes=5),
            src_ips=("203.0.113.5",),
        )
        result = recall([campaign()], [finding])
        self.assertEqual(result.rate, 1.0)

    def test_matches_by_source_even_when_detection_name_differs(self):
        # Attribution is by source address. The prompt lets the model coin a detection name,
        # so requiring the names to agree scored 0% recall on findings that had correctly
        # identified the campaign.
        finding = Finding(
            id="f1",
            title="authorized_keys write",
            detection="ssh-authorized-keys-injection",
            start=T0,
            end=T0 + timedelta(minutes=5),
            src_ips=("203.0.113.5",),
        )
        c = campaign(expected_detection="ssh-authorized-keys-write")
        self.assertEqual(recall([c], [finding]).rate, 1.0)

    def test_reports_the_detection_name_actually_used(self):
        from soclab.eval.metrics import detection_names

        finding = Finding(
            id="f1",
            title="t",
            detection="model-invented-name",
            start=T0,
            end=T0 + timedelta(minutes=1),
            src_ips=("203.0.113.5",),
        )
        result = recall([campaign()], [finding])
        names = detection_names(result, [finding])
        self.assertEqual(names[0][1], "ssh-bruteforce-burst")
        self.assertEqual(names[0][2], "model-invented-name")

    def test_missed_when_outside_the_window(self):
        finding = Finding(
            id="f1",
            title="bf",
            detection="ssh-bruteforce-burst",
            start=T0 + timedelta(hours=2),
            end=T0 + timedelta(hours=2, minutes=5),
            src_ips=("203.0.113.5",),
        )
        self.assertEqual(recall([campaign()], [finding]).rate, 0.0)

    def test_missed_when_different_source(self):
        finding = Finding(
            id="f1",
            title="bf",
            detection="ssh-bruteforce-burst",
            start=T0,
            end=T0 + timedelta(minutes=5),
            src_ips=("198.51.100.1",),
        )
        self.assertEqual(recall([campaign()], [finding]).rate, 0.0)

    def test_empty_is_zero_not_an_error(self):
        self.assertEqual(recall([], []).rate, 0.0)


class TestFalsePositives(unittest.TestCase):
    def labels(self) -> LabelSet:
        return LabelSet(
            campaigns=[campaign()],
            baseline_windows=[
                (T0 - timedelta(hours=12), T0),
                (T0 + timedelta(hours=1), T0 + timedelta(hours=13)),
            ],
        )

    def test_counts_only_baseline_findings(self):
        labels = self.labels()
        in_baseline = Finding(
            id="f1", title="noise", start=T0 - timedelta(hours=2), end=T0 - timedelta(hours=2)
        )
        in_campaign = Finding(
            id="f2",
            title="real",
            detection="ssh-bruteforce-burst",
            start=T0,
            end=T0 + timedelta(minutes=1),
            src_ips=("203.0.113.5",),
        )
        result = false_positives([in_baseline, in_campaign], labels)
        self.assertEqual(result.count, 1)
        self.assertEqual(result.unclassified, 0)

    def test_rate_is_per_24h(self):
        labels = self.labels()  # 24 baseline hours
        findings = [
            Finding(id=f"f{i}", title="noise", start=T0 - timedelta(hours=1), end=T0 - timedelta(hours=1))
            for i in range(3)
        ]
        result = false_positives(findings, labels)
        self.assertAlmostEqual(result.per_24h, 3.0, places=6)

    def test_outside_everything_is_unclassified_not_fp(self):
        labels = self.labels()
        stray = Finding(
            id="f1", title="stray", start=T0 + timedelta(minutes=30), end=T0 + timedelta(minutes=30)
        )
        result = false_positives([stray], labels)
        self.assertEqual(result.count, 0)
        self.assertEqual(result.unclassified, 1)


class TestQueryValidity(unittest.TestCase):
    def test_counts_first_try_only(self):
        attempts = [
            QueryAttempt("q", "FROM cowrie", parsed=True, executed=True),
            QueryAttempt("q", "SUMMARIZE", parsed=False, executed=False),
            QueryAttempt("q", "FROM cowrie | bad", parsed=True, executed=False),
        ]
        result = query_validity(attempts)
        self.assertEqual(result.total, 3)
        self.assertEqual(result.valid, 1)
        self.assertEqual(result.parse_failures, 1)
        self.assertEqual(result.execution_failures, 1)
        self.assertAlmostEqual(result.rate, 1 / 3)


class TestCost(unittest.TestCase):
    def test_per_investigation(self):
        cost = CostResult(
            investigations=2, prompt_tokens=1000, completion_tokens=200, seconds=10.0
        )
        self.assertEqual(cost.tokens_per_investigation, 600)
        self.assertEqual(cost.seconds_per_investigation, 5.0)
        self.assertEqual(cost.tokens_per_second, 20.0)


class TestDetector(unittest.TestCase):
    def setUp(self):
        self.source = SyntheticSource(seed=1337, days=1.0)
        self.findings = Detector().run(self.source.iter_events())

    def test_finds_every_campaign(self):
        result = recall(self.source.campaigns, self.findings)
        self.assertEqual(result.rate, 1.0, [c.id for c in result.missed])

    def test_no_false_positives_on_background(self):
        labels = LabelSet(
            campaigns=self.source.campaigns,
            baseline_windows=self.source.baseline_windows,
        )
        result = false_positives(self.findings, labels)
        self.assertEqual(result.count, 0, [f.title for f in self.findings])

    def test_common_passwords_are_excluded_from_stuffing(self):
        # The rule that made 315 false positives per day before this exclusion existed.
        self.assertIn("123456", COMMON_PASSWORDS)
        self.assertNotIn("Spring2026!", COMMON_PASSWORDS)

    def test_detection_names_are_stable(self):
        names = {f.detection for f in self.findings}
        self.assertEqual(
            names,
            {
                "ssh-bruteforce-burst",
                "telnet-default-creds-download",
                "credential-stuffing-multi-ip",
                "username-command-injection",
            },
        )


if __name__ == "__main__":
    unittest.main()
