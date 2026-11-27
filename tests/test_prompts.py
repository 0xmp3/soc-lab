"""The prompt's own few-shot examples must be valid.

This is a regression test for a real bug, not a hypothetical one. `QUERY_SYSTEM` used to
contain the syntax hint:

    ES|QL syntax: `STATS count() BY field`

which is the exact form ES|QL rejects — every aggregate needs an alias. The model was not
bad at ES|QL; it was following the instructions. The result was 27% query validity, and it
took reading the prompt rather than the output to see why.

So: a prompt that ships a query the engine would refuse is a bug, and it is testable offline
because the guardrail validates index, pipe, aggregate aliases and field names without a
cluster.
"""

from __future__ import annotations

import re
import unittest

from soclab.agent import prompts
from soclab.agent.guardrails import ALLOWED_FIELDS, validate_query


def example_queries() -> list[str]:
    return [
        line.strip()
        for line in prompts.QUERY_SYSTEM.splitlines()
        if line.strip().startswith("FROM ")
    ]


class TestQueryPromptExamples(unittest.TestCase):
    def test_there_are_enough_examples(self):
        # Few-shot is what moved query validity from 27% to 100%; a prompt that loses them
        # silently would quietly regress that number.
        self.assertGreaterEqual(len(example_queries()), 4)

    def test_every_example_passes_the_guardrail(self):
        for query in example_queries():
            with self.subTest(query=query[:60]):
                check = validate_query(query)
                self.assertTrue(check.ok, f"{query[:80]} -> {check.reason}")

    def test_prompt_never_shows_an_unaliased_aggregate_as_valid(self):
        """The original bug, asserted precisely.

        A substring check is not enough: the prompt deliberately shows the wrong form to warn
        against it ("never `STATS count() BY source.ip`"). So the rule is that an unaliased
        aggregate may only appear on a line that also says "never".
        """
        pattern = re.compile(r"stats\s+(count|sum|avg|min|max|percentile)\s*\(", re.IGNORECASE)
        lines = prompts.QUERY_SYSTEM.splitlines()
        for index, line in enumerate(lines):
            if not pattern.search(line):
                continue
            # Warnings wrap: "..., never" can sit on the line above the bad form.
            context = " ".join(lines[max(0, index - 1) : index + 2]).lower()
            with self.subTest(line=line.strip()[:70]):
                self.assertIn(
                    "never",
                    context,
                    f"unaliased aggregate presented without a warning: {line.strip()[:90]}",
                )

    def test_example_queries_avoid_kusto_verbs(self):
        for query in example_queries():
            lowered = query.lower()
            for verb in ("summarize", "project ", "extend ", "datatable", "take "):
                with self.subTest(query=query[:50], verb=verb):
                    self.assertNotIn(verb, lowered)

    def test_prompt_states_the_alias_rule(self):
        self.assertIn("Every aggregate needs an alias", prompts.QUERY_SYSTEM)

    def test_prompt_states_the_pipe_rule(self):
        self.assertIn("pipe is mandatory", prompts.QUERY_SYSTEM)

    def test_examples_only_use_allowed_fields(self):
        # validate_query already enforces this; asserting it separately means the failure
        # message names the field instead of "guardrail rejected".
        for query in example_queries():
            check = validate_query(query)
            if not check.ok:
                continue
            for field in check.fields:
                with self.subTest(field=field):
                    self.assertIn(field, ALLOWED_FIELDS)

    def test_examples_start_with_the_lab_index(self):
        for query in example_queries():
            self.assertTrue(query.startswith("FROM cowrie"), query[:60])


class TestTriageSchema(unittest.TestCase):
    def test_findings_schema_requires_a_source(self):
        # A finding with no source address cannot be attributed, matched to a label, or
        # acted on — so the schema demands one rather than hoping for it.
        required = prompts.FINDINGS_SCHEMA["properties"]["findings"]["items"]["required"]
        self.assertIn("src_ips", required)
        self.assertIn("detection", required)


if __name__ == "__main__":
    unittest.main()
