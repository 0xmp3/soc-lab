#!/usr/bin/env python3
"""Run the agent against the real replayed day and produce the four numbers.

    py -3.12 scripts/agent-eval.py --url https://192.168.7.128:9200 \
        --labels data/labels-2026-10-22.json --model gemma

Every question goes through the full loop: model -> ES|QL -> guardrail -> execute -> triage.
Nothing is stubbed. The point is to find out what a mid-size local model actually does with
this schema, not to make it look good.
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from soclab.agent.executor import ElasticExecutor  # noqa: E402
from soclab.agent.guardrails import TokenBudget  # noqa: E402
from soclab.agent.loop import investigate  # noqa: E402
from soclab.agent.model import ChatModel  # noqa: E402
from soclab.eval.metrics import (  # noqa: E402
    CostResult,
    EvalReport,
    false_positives,
    query_validity,
    recall,
)
from soclab.eval.report import render_markdown  # noqa: E402
from soclab.labels import LabelSet  # noqa: E402

CREDS = Path("data/vm/elastic-credentials.txt")
CA = Path("data/vm/http_ca.crt")

QUESTIONS = [
    "Which source IP sent the most failed login attempts, and how many?",
    "Is anyone trying to write to SSH authorized_keys?",
    "Which usernames and passwords are tried most often?",
    "Are there commands that fetch a payload with busybox or wget?",
    "How many successful logins were there, and from which sources?",
    "Which file hashes are downloaded most often?",
]


def read_creds(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith(" ") and "lab VM" not in line:
            key, _, value = line.partition(":")
            out[key.strip()] = value.strip()
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url")
    parser.add_argument("--index", default="cowrie")
    parser.add_argument("--labels", default="data/labels-2026-10-22.json")
    parser.add_argument("--model-url", default="http://127.0.0.1:8088/v1")
    parser.add_argument("--model", default="gemma")
    parser.add_argument("--budget", type=int, default=500_000)
    parser.add_argument("--out", default="docs/agent-eval.md")
    parser.add_argument("--audit", default="data/out/agent-audit.jsonl")
    args = parser.parse_args()

    creds = read_creds(CREDS)
    executor = ElasticExecutor(
        args.url or creds["url"],
        username=creds.get("user", "elastic"),
        password=creds["password"],
        ca_cert=str(CA) if CA.exists() else None,
        verify_hostname=False,
    )
    model = ChatModel(base_url=args.model_url, model=args.model)
    labels = LabelSet.load(Path(args.labels))

    budget = TokenBudget(max_tokens=args.budget)
    findings = []
    attempts = []
    investigations = []
    started = time.perf_counter()

    for i, question in enumerate(QUESTIONS, 1):
        print(f"\n[{i}/{len(QUESTIONS)}] {question}", flush=True)
        inv = investigate(
            question, model, executor, budget, audit_path=Path(args.audit)
        )
        investigations.append(inv)
        attempts.extend(inv.attempts)
        findings.extend(inv.findings)

        print(f"  query: {inv.query[:160] if inv.query else '(none)'}", flush=True)
        if inv.error:
            print(f"  ERROR: {inv.error[:200]}", flush=True)
        if inv.result and inv.result.ok:
            print(f"  rows: {inv.result.row_count}", flush=True)
        print(
            f"  findings: {len(inv.findings)}"
            f"  tokens: {inv.prompt_tokens}+{inv.completion_tokens}"
            f"  time: {inv.model_seconds:.0f}s",
            flush=True,
        )
        for f in inv.findings:
            print(f"    - {f.title[:80]} [{f.detection}] ips={len(f.src_ips)}", flush=True)

    elapsed = time.perf_counter() - started

    recall_result = recall(labels.campaigns, findings)
    fp_result = false_positives(findings, labels)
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
        model=f"{args.model} (llama.cpp, reasoning budget 512)",
        source=f"canarydash 2026-10-22, {args.index}",
        notes=[
            f"{len(QUESTIONS)} questions, {elapsed:.0f}s wall, "
            f"budget {budget.used:,}/{budget.max_tokens:,} tokens.",
            "Baseline is a set of sources, not a set of hours: background scanning never "
            "stops in this capture, so a quiet window does not exist. A finding counted "
            "here is an unlabelled source, not a proven false positive.",
            "Findings were matched to campaigns by source address, not detection name: the "
            "prompt lets the model coin a name, so name agreement measures taxonomy, not detection.",
        ],
    )

    markdown = render_markdown(report)
    print()
    print(markdown)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(markdown, encoding="utf-8")
    print(f"\nwritten to {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
