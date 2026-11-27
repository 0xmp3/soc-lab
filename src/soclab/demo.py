"""End-to-end demo with no downloads, no SIEM and no model.

    PYTHONPATH=src py -3.12 -m soclab.demo

Runs the whole pipeline against synthetic traffic that carries its own ground truth:

    source -> replay harness -> NDJSON (the stub ingest endpoint)
    source -> detector -> findings
    findings + labels -> the four eval numbers
    scripted model -> agent loop -> query validity and cost

The numbers are not a result. They are proof that the machinery produces numbers, and a
regression baseline for when real data arrives.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .agent.executor import DryRunExecutor, QueryResult
from .agent.guardrails import TokenBudget
from .agent.loop import investigate
from .agent.model import ScriptedModel
from .detect import Detector
from .eval.metrics import (
    CostResult,
    EvalReport,
    false_positives,
    query_validity,
    recall,
)
from .eval.report import render_markdown
from .labels import labels_from_source
from .replay import replay
from .sinks.dryrun import DryRunSink
from .sources.synthetic import SyntheticSource

OUT = Path("data/out")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)

    # ---- 1. generate + replay -----------------------------------------
    source = SyntheticSource(seed=1337, days=1.0)
    events = list(source.iter_events())
    print(f"source: {len(events):,} events over 1 day, {len(source.campaigns)} campaigns")

    sink = DryRunSink(OUT / "demo.ndjson")
    stats = replay(source, sink, speed=0.0, batch_size=500)
    print(f"replay: {json.dumps(stats.as_dict())}")

    # ---- 2. detect -----------------------------------------------------
    detector = Detector()
    findings = detector.run(events)
    print(f"detector: {len(findings)} findings")

    # ---- 3. eval -------------------------------------------------------
    labels = labels_from_source(source)
    labels.save(OUT / "labels.json")

    recall_result = recall(labels.campaigns, findings)
    fp_result = false_positives(findings, labels)

    # ---- 4. agent loop, scripted --------------------------------------
    good_query = (
        "FROM cowrie | WHERE event.action == \"cowrie.login.failed\" "
        "| STATS attempts = count() BY source.ip | SORT attempts DESC | LIMIT 10"
    )
    bad_query = "FROM cowrie | SUMMARIZE count() BY source.ip"
    scripted = ScriptedModel(
        responses=[
            good_query,
            json.dumps(
                {
                    "findings": [
                        {
                            "title": "Brute force from 203.0.113.42",
                            "description": "180 failed logins then a success.",
                            "detection": "ssh-bruteforce-burst",
                            "mitre": {"tactic": "Credential Access", "technique": "Brute Force", "id": "T1110"},
                            "log_lines": ["login attempt [root/toor] succeeded"],
                            "confidence": "High",
                            "recommendations": ["create incident", "block_ip"],
                            "indicators_of_compromise": ["203.0.113.42"],
                            "tags": ["suspicious login"],
                            "notes": "",
                        }
                    ]
                }
            ),
            bad_query,
            good_query,
            json.dumps({"findings": []}),
        ]
    )
    executor = DryRunExecutor(
        {
            "STATS attempts": QueryResult(
                columns=["source.ip", "attempts"],
                rows=[["203.0.113.42", 180], ["203.0.113.7", 3]],
                took_ms=12.0,
            )
        }
    )
    budget = TokenBudget(max_tokens=200_000)
    investigations = [
        investigate("Which source made the most failed logins?", scripted, executor, budget),
        investigate("Is anyone brute forcing us?", scripted, executor, budget),
    ]
    attempts = [a for inv in investigations for a in inv.attempts]
    qv_result = query_validity(attempts)
    cost = CostResult(
        investigations=len(investigations),
        prompt_tokens=sum(i.prompt_tokens for i in investigations),
        completion_tokens=sum(i.completion_tokens for i in investigations),
        seconds=sum(i.model_seconds for i in investigations),
    )

    report = EvalReport(
        recall=recall_result,
        false_positives=fp_result,
        query_validity=qv_result,
        cost=cost,
        model="scripted (no model)",
        source="synthetic seed=1337",
        notes=[
            "Synthetic traffic with known ground truth — these numbers validate the "
            "machinery, not a detection.",
            "The second investigation's first query used SUMMARIZE (Kusto) and was "
            "rejected by the guardrail, then retried correctly — that is the query-validity "
            "metric doing its job.",
        ],
    )

    markdown = render_markdown(report)
    (OUT / "eval.md").write_text(markdown, encoding="utf-8")
    print()
    print(markdown)
    print(f"artefacts: {OUT / 'demo.ndjson'}, {OUT / 'labels.json'}, {OUT / 'eval.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
