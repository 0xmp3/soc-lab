"""The agent loop, driven by a scripted model."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from soclab.agent.executor import DryRunExecutor, QueryResult
from soclab.agent.guardrails import GuardrailError, TokenBudget
from soclab.agent.loop import investigate
from soclab.agent.model import ScriptedModel, strip_fences

GOOD_QUERY = (
    'FROM cowrie | WHERE event.action == "cowrie.login.failed" '
    "| STATS attempts = count() BY source.ip | SORT attempts DESC | LIMIT 10"
)
FINDINGS = json.dumps(
    {
        "findings": [
            {
                "title": "Brute force",
                "description": "180 failures then a success",
                "detection": "ssh-bruteforce-burst",
                "mitre": {"tactic": "Credential Access", "technique": "Brute Force", "id": "T1110"},
                "log_lines": ["login attempt [root/toor] succeeded"],
                "confidence": "High",
                "recommendations": ["create incident"],
            }
        ]
    }
)


def executor() -> DryRunExecutor:
    return DryRunExecutor(
        {
            "STATS attempts": QueryResult(
                columns=["source.ip", "attempts"],
                rows=[["203.0.113.42", 180]],
                took_ms=5.0,
            )
        }
    )


class TestStripFences(unittest.TestCase):
    def test_removes_markdown_fence(self):
        self.assertEqual(strip_fences("```\nFROM cowrie\n```"), "FROM cowrie")

    def test_leaves_plain_text(self):
        self.assertEqual(strip_fences("FROM cowrie"), "FROM cowrie")


class TestInvestigate(unittest.TestCase):
    def test_happy_path(self):
        model = ScriptedModel(responses=[GOOD_QUERY, FINDINGS])
        inv = investigate("who is brute forcing?", model, executor())
        self.assertTrue(inv.ok, inv.error)
        self.assertEqual(len(inv.findings), 1)
        self.assertEqual(inv.findings[0].detection, "ssh-bruteforce-burst")
        self.assertEqual(inv.result.row_count, 1)
        self.assertEqual(len(inv.attempts), 1)
        self.assertTrue(inv.attempts[0].valid_first_try)

    def test_rejected_query_is_retried_once(self):
        model = ScriptedModel(responses=["FROM cowrie | SUMMARIZE count()", GOOD_QUERY, FINDINGS])
        inv = investigate("who is brute forcing?", model, executor())
        self.assertTrue(inv.ok, inv.error)
        self.assertEqual(len(inv.attempts), 2)
        self.assertFalse(inv.attempts[0].parsed)
        self.assertTrue(inv.attempts[1].valid_first_try)
        self.assertIn("Kusto", inv.query_error)

    def test_retry_exhausted_reports_guardrail_error(self):
        model = ScriptedModel(responses=["FROM cowrie | SUMMARIZE count()", "FROM nope | LIMIT 1"])
        inv = investigate("q", model, executor())
        self.assertFalse(inv.ok)
        self.assertIn("guardrail", inv.error)

    def test_execution_failure_is_recorded(self):
        model = ScriptedModel(responses=[GOOD_QUERY])
        failing = DryRunExecutor(
            responses={"STATS": QueryResult(error="HTTP 400: unknown field")}
        )
        inv = investigate("q", model, failing)
        self.assertFalse(inv.ok)
        self.assertIn("execution", inv.error)
        self.assertFalse(inv.attempts[-1].executed)

    def test_malformed_json_is_an_error_not_a_crash(self):
        model = ScriptedModel(responses=[GOOD_QUERY, "this is not json"])
        inv = investigate("q", model, executor())
        self.assertFalse(inv.ok)
        self.assertIn("invalid JSON", inv.error)

    def test_empty_findings_is_valid(self):
        model = ScriptedModel(responses=[GOOD_QUERY, json.dumps({"findings": []})])
        inv = investigate("q", model, executor())
        self.assertTrue(inv.ok, inv.error)
        self.assertEqual(inv.findings, [])

    def test_budget_is_charged_and_enforced(self):
        model = ScriptedModel(responses=[GOOD_QUERY, FINDINGS])
        budget = TokenBudget(max_tokens=10)
        with self.assertRaises(GuardrailError):
            investigate("q", model, executor(), budget)

    def test_audit_log_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "audit.jsonl"
            model = ScriptedModel(responses=[GOOD_QUERY, FINDINGS])
            investigate("q", model, executor(), audit_path=path)
            lines = path.read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(lines), 1)
            record = json.loads(lines[0])
            self.assertEqual(record["question"], "q")
            self.assertEqual(record["findings"], ["Brute force"])


if __name__ == "__main__":
    unittest.main()
