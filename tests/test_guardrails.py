"""Guardrails: the allowlists, the budget, and the action gate."""

from __future__ import annotations

import unittest

from soclab.agent.guardrails import (
    Action,
    ActionGate,
    GuardrailError,
    TokenBudget,
    validate_query,
)


class TestQueryValidation(unittest.TestCase):
    def test_accepts_a_plain_query(self):
        check = validate_query(
            'FROM cowrie | WHERE event.action == "cowrie.login.failed" | LIMIT 10'
        )
        self.assertTrue(check.ok, check.reason)
        self.assertEqual(check.index, "cowrie")

    def test_accepts_aggregation_with_alias(self):
        # The alias `attempts` is defined by the query, so it must not be treated as an
        # unknown field. This was a real bug: every aggregation was rejected.
        check = validate_query(
            "FROM cowrie | STATS attempts = count() BY source.ip "
            "| SORT attempts DESC | LIMIT 10"
        )
        self.assertTrue(check.ok, check.reason)

    def test_accepts_eval_alias(self):
        check = validate_query(
            "FROM cowrie | EVAL hour = date_trunc(1 hour, @timestamp) | KEEP hour"
        )
        self.assertTrue(check.ok, check.reason)

    def test_rejects_kusto_verb_with_a_useful_message(self):
        check = validate_query("FROM cowrie | SUMMARIZE count() BY source.ip")
        self.assertFalse(check.ok)
        self.assertIn("Kusto", check.reason)
        self.assertIn("STATS", check.reason)

    def test_rejects_unknown_field(self):
        check = validate_query("FROM cowrie | WHERE device.name == \"x\"")
        self.assertFalse(check.ok)
        self.assertIn("device.name", check.reason)

    def test_rejects_unknown_index(self):
        check = validate_query("FROM windows-logs | LIMIT 1")
        self.assertFalse(check.ok)
        self.assertIn("not allowed", check.reason)

    def test_rejects_write_verbs(self):
        for query in (
            "FROM cowrie | DELETE",
            "FROM cowrie | UPDATE x",
            "FROM cowrie | POST",
        ):
            with self.subTest(query=query):
                self.assertFalse(validate_query(query).ok)

    def test_rejects_non_from_start(self):
        self.assertFalse(validate_query("SELECT * FROM cowrie").ok)

    def test_rejects_empty(self):
        self.assertFalse(validate_query("   ").ok)

    def test_verb_inside_a_string_literal_is_data(self):
        # "delete" appears only inside a quoted value, so it is not a command.
        check = validate_query(
            'FROM cowrie | WHERE message like "*delete*" | LIMIT 5'
        )
        self.assertTrue(check.ok, check.reason)

    def test_wildcard_index_allowed(self):
        self.assertTrue(validate_query("FROM cowrie-* | LIMIT 1").ok)


class TestTokenBudget(unittest.TestCase):
    def test_charges_and_reports(self):
        budget = TokenBudget(max_tokens=100)
        budget.charge(30, 20)
        self.assertEqual(budget.used, 50)
        self.assertEqual(budget.remaining, 50)

    def test_raises_when_exhausted(self):
        budget = TokenBudget(max_tokens=100)
        budget.charge(60, 30)
        with self.assertRaises(GuardrailError):
            budget.charge(20, 20)

    def test_exact_fit_allowed(self):
        budget = TokenBudget(max_tokens=100)
        budget.charge(50, 50)
        self.assertEqual(budget.remaining, 0)


class TestActionGate(unittest.TestCase):
    def test_dry_run_by_default(self):
        gate = ActionGate()
        record = gate.check(Action("isolate_host", "target-vm", "test"))
        self.assertFalse(record["executed"])
        self.assertEqual(record["mode"], "dry-run")

    def test_armed_requires_allowlisted_target(self):
        gate = ActionGate(armed=True, allowed_targets=frozenset({"target-vm"}))
        record = gate.check(Action("isolate_host", "target-vm", "test"))
        # Armed, allowlisted, but no mechanism wired: that is a failure, not a success.
        self.assertFalse(record["executed"])
        self.assertEqual(record["result"], {"error": "no handler wired"})
        with self.assertRaises(GuardrailError):
            gate.check(Action("isolate_host", "my-workstation", "test"))

    def test_armed_with_handler_executes_and_records_the_result(self):
        calls = []

        def handler(name: str, target: str, reason: str) -> dict:
            calls.append((name, target, reason))
            return {"host": target, "isolated": True}

        gate = ActionGate(
            armed=True,
            allowed_targets=frozenset({"target-vm"}),
            handler=handler,
        )
        record = gate.check(Action("isolate_host", "target-vm", "beaconing"))
        self.assertTrue(record["executed"])
        self.assertEqual(record["result"]["isolated"], True)
        self.assertEqual(calls, [("isolate_host", "target-vm", "beaconing")])

    def test_handler_failure_is_recorded_not_swallowed(self):
        def handler(name: str, target: str, reason: str) -> dict:
            raise RuntimeError("endpoint unreachable")

        gate = ActionGate(
            armed=True, allowed_targets=frozenset({"target-vm"}), handler=handler
        )
        record = gate.check(Action("isolate_host", "target-vm", "test"))
        self.assertFalse(record["executed"])
        self.assertIn("endpoint unreachable", record["result"]["error"])

    def test_dry_run_never_calls_the_handler(self):
        called = []
        gate = ActionGate(handler=lambda *a: called.append(a) or {})
        gate.check(Action("isolate_host", "target-vm", "test"))
        self.assertEqual(called, [])

    def test_unknown_action_rejected(self):
        gate = ActionGate(armed=True)
        with self.assertRaises(GuardrailError):
            gate.check(Action("rm_rf", "target-vm", "test"))

    def test_non_stateful_action_never_executes(self):
        gate = ActionGate(armed=True, allowed_targets=frozenset({"x"}))
        record = gate.check(Action("monitor", "x", "watch"))
        self.assertFalse(record["executed"])


class TestWildcardLikeIsRejected(unittest.TestCase):
    """`LIKE "%x%"` returns zero rows with no error — a silent miss, not a miss.

    Measured against the live index: `LIKE "%busybox%"` -> 0 rows, `RLIKE ".*busybox.*"` ->
    285,897 rows. In a report, zero rows reads as "this never happened", so the guardrail
    must refuse to let a detection be built that way.
    """

    def test_double_quoted_wildcard_rejected(self):
        check = validate_query(
            'FROM cowrie | WHERE process.command_line LIKE "%busybox%" | STATS n = COUNT(*)'
        )
        self.assertFalse(check.ok)
        self.assertIn("RLIKE", check.reason)
        self.assertIn("busybox", check.reason)

    def test_single_quoted_wildcard_rejected(self):
        check = validate_query(
            "FROM cowrie | WHERE message LIKE '%authorized_keys%' | LIMIT 10"
        )
        self.assertFalse(check.ok)
        self.assertIn("RLIKE", check.reason)

    def test_exact_like_still_allowed(self):
        # Exact LIKE is verified working against the live index (2,158,598 rows).
        check = validate_query(
            'FROM cowrie | WHERE observer.name LIKE "cowrie" | STATS n = COUNT(*)'
        )
        self.assertTrue(check.ok, check.reason)

    def test_rlike_allowed(self):
        check = validate_query(
            'FROM cowrie | WHERE process.command_line RLIKE ".*busybox.*" | STATS n = COUNT(*)'
        )
        self.assertTrue(check.ok, check.reason)


if __name__ == "__main__":
    unittest.main()
