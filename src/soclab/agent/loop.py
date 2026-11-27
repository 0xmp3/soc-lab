"""The agent loop: question -> ES|QL -> results -> findings.

Four steps, each of which can fail in a way the eval needs to count:

  1. generate a query            (failure: unparseable, or rejected by guardrails)
  2. execute it                  (failure: ES|QL error from the SIEM)
  3. triage the results          (failure: no findings, or malformed JSON)
  4. record tokens and seconds   (the cost story)

A rejected query gets exactly one retry with the error fed back. That is deliberate: the
"query validity" metric is about first-try correctness, and unlimited retries would hide it.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..eval.metrics import Finding, QueryAttempt
from . import prompts
from .executor import Executor, QueryResult
from .guardrails import GuardrailError, TokenBudget, validate_query
from .model import ChatModel, ScriptedModel, strip_fences


@dataclass
class Investigation:
    question: str
    query: str = ""
    query_error: str | None = None
    result: QueryResult | None = None
    findings: list[Finding] = field(default_factory=list)
    attempts: list[QueryAttempt] = field(default_factory=list)
    # Containment decisions taken (or refused) for this investigation's findings.
    decisions: list[dict] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    model_seconds: float = 0.0
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


def _parse_findings(text: str) -> list[Finding]:
    """Parse the model's JSON into Findings. Tolerant of a bare array."""
    cleaned = strip_fences(text)
    try:
        payload = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ValueError(f"model returned invalid JSON: {exc}") from exc

    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = payload.get("findings") or []
    else:
        raise ValueError("model returned neither an object nor an array")

    findings: list[Finding] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        mitre = item.get("mitre") or {}
        findings.append(
            Finding(
                id=f"f{index + 1}",
                title=str(item.get("title", "untitled")),
                detection=item.get("detection"),
                src_ips=tuple(str(x) for x in (item.get("src_ips") or [])),
                sensor=(str(item["sensor"]) if item.get("sensor") else None),
                confidence=str(item.get("confidence", "Medium")),
                mitre=mitre.get("id") if isinstance(mitre, dict) else None,
                evidence=tuple(str(x) for x in (item.get("log_lines") or [])),
                recommendations=tuple(
                    str(x) for x in (item.get("recommendations") or [])
                ),
            )
        )
    return findings


def investigate(
    question: str,
    model: ChatModel | ScriptedModel,
    executor: Executor,
    budget: TokenBudget | None = None,
    *,
    max_retries: int = 1,
    audit_path: str | Path | None = None,
    policy: object | None = None,
    action_gate: object | None = None,
) -> Investigation:
    """Run one investigation, converting a model-side failure into a recorded error.

    A context overflow or an unreachable endpoint is a property of that single
    investigation, not a reason to abort a 6-question eval half way through — which is what
    happened the first time a 16k-token triage prompt met an 8k context.

    `policy` and `action_gate` are duck-typed to keep this module free of a circular import.
    Give both and a finding will travel as far as the gate allows; give neither and the loop
    stops at findings, which is the safe default.
    """
    try:
        return _investigate(
            question,
            model,
            executor,
            budget,
            max_retries=max_retries,
            audit_path=audit_path,
            policy=policy,
            action_gate=action_gate,
        )
    except RuntimeError as exc:
        inv = Investigation(question=question, error=f"model: {exc}")
        _audit(audit_path, inv)
        return inv


def _investigate(
    question: str,
    model: ChatModel | ScriptedModel,
    executor: Executor,
    budget: TokenBudget | None = None,
    *,
    max_retries: int = 1,
    audit_path: str | Path | None = None,
    policy: object | None = None,
    action_gate: object | None = None,
) -> Investigation:
    budget = budget or TokenBudget()
    started = time.monotonic()
    inv = Investigation(question=question)

    # ---- 1. generate ---------------------------------------------------
    messages = [
        {"role": "system", "content": prompts.QUERY_SYSTEM},
        {"role": "user", "content": prompts.QUERY_USER.format(question=question)},
    ]
    completion = model.complete(messages, max_tokens=1024)
    budget.charge(completion.prompt_tokens, completion.completion_tokens)
    inv.prompt_tokens += completion.prompt_tokens
    inv.completion_tokens += completion.completion_tokens
    inv.model_seconds += completion.seconds
    query = strip_fences(completion.text)

    if not query and completion.truncated:
        inv.error = (
            "model ran out of tokens while thinking (raise max_tokens or disable reasoning)"
        )
        inv.seconds = time.monotonic() - started
        _audit(audit_path, inv)
        return inv

    check = validate_query(query)
    attempt = QueryAttempt(prompt=question, query=query, parsed=check.ok, executed=False)
    inv.attempts.append(attempt)

    # ---- 1b. one retry, with the rejection fed back --------------------
    if not check.ok and max_retries > 0:
        inv.query_error = check.reason
        retry_messages = [
            {"role": "system", "content": prompts.QUERY_SYSTEM},
            {
                "role": "user",
                "content": prompts.QUERY_RETRY_USER.format(
                    error=check.reason, question=question
                ),
            },
        ]
        completion = model.complete(retry_messages, max_tokens=1024)
        budget.charge(completion.prompt_tokens, completion.completion_tokens)
        inv.prompt_tokens += completion.prompt_tokens
        inv.completion_tokens += completion.completion_tokens
        inv.model_seconds += completion.seconds
        query = strip_fences(completion.text)
        if not query and completion.truncated:
            inv.error = (
                "model ran out of tokens while thinking "
                "(raise max_tokens or disable reasoning)"
            )
            inv.seconds = time.monotonic() - started
            _audit(audit_path, inv)
            return inv
        check = validate_query(query)
        inv.attempts.append(
            QueryAttempt(prompt=question, query=query, parsed=check.ok, executed=False)
        )

    inv.query = query
    if not check.ok:
        inv.error = f"guardrail: {check.reason}"
        inv.seconds = time.monotonic() - started
        _audit(audit_path, inv)
        return inv

    # ---- 2. execute ----------------------------------------------------
    result = executor.run(query)
    inv.result = result
    inv.attempts[-1] = QueryAttempt(
        prompt=question,
        query=query,
        parsed=True,
        executed=result.ok,
        error=result.error,
    )
    if not result.ok:
        inv.error = f"execution: {result.error}"
        inv.seconds = time.monotonic() - started
        _audit(audit_path, inv)
        return inv

    # ---- 3. triage -----------------------------------------------------
    triage_messages = [
        {"role": "system", "content": prompts.TRIAGE_SYSTEM},
        {
            "role": "user",
            "content": prompts.TRIAGE_USER.format(
                question=question,
                query=query,
                row_count=result.row_count,
                results=prompts.render_results(result.columns, result.rows),
            ),
        },
    ]
    completion = model.complete(
        triage_messages, json_schema=prompts.FINDINGS_SCHEMA, max_tokens=4096
    )
    budget.charge(completion.prompt_tokens, completion.completion_tokens)
    inv.prompt_tokens += completion.prompt_tokens
    inv.completion_tokens += completion.completion_tokens
    inv.model_seconds += completion.seconds

    try:
        inv.findings = _parse_findings(completion.text)
    except ValueError as exc:
        inv.error = str(exc)

    # ---- 3b. enrich ----------------------------------------------------
    # The sensor is a property of the index, not of the row the model happened to select.
    # Asking the model to report infrastructure metadata invites it to invent one, so the
    # harness resolves it: which observer actually saw these source addresses.
    if inv.findings:
        inv.findings = _resolve_sensors(inv.findings, executor)

    # ---- 4. respond ----------------------------------------------------
    # The model's recommendations are advisory. The policy decides, the inventory resolves
    # the target, and the gate decides whether the action is permitted to run at all.
    if policy is not None and inv.findings:
        inv.decisions = _respond(inv.findings, policy, action_gate)

    inv.seconds = time.monotonic() - started
    _audit(audit_path, inv)
    return inv


def _resolve_sensors(
    findings: list[Finding], executor: Executor, index: str = "cowrie"
) -> list[Finding]:
    """Attach the observing sensor to findings that lack one.

    A finding with no sensor cannot be mapped to an asset, so the policy refuses it. Rather
    than have the model guess at infrastructure, ask the index which observer actually saw
    the source addresses the finding names.
    """
    resolved: list[Finding] = []
    for finding in findings:
        if finding.sensor or not finding.src_ips:
            resolved.append(finding)
            continue
        quoted = ", ".join(f'"{ip}"' for ip in finding.src_ips[:20])
        query = (
            f"FROM {index} | WHERE source.ip IN ({quoted}) "
            "| STATS n = COUNT(*) BY observer.name | SORT n DESC | LIMIT 1"
        )
        result = executor.run(query)
        if not result.ok or not result.rows:
            resolved.append(finding)
            continue
        try:
            sensor = str(result.rows[0][result.columns.index("observer.name")])
        except (ValueError, IndexError):
            resolved.append(finding)
            continue
        resolved.append(replace(finding, sensor=sensor))
    return resolved


def _respond(findings: list[Finding], policy: object, gate: object | None) -> list[dict]:
    """Evaluate each finding against the policy and, if permitted, submit it to the gate."""
    records: list[dict] = []
    for finding in findings:
        decision = policy.decide(finding)  # type: ignore[attr-defined]
        record: dict[str, Any] = {
            "finding": finding.title,
            "detection": finding.detection,
            "confidence": finding.confidence,
            "sensor": finding.sensor,
            "allowed": decision.allowed,
            "reason": decision.reason,
            "action": None,
            "gate": None,
        }
        if decision.action is not None:
            record["action"] = {
                "name": decision.action.name,
                "target": decision.action.target,
            }
            if gate is not None:
                try:
                    record["gate"] = gate.check(decision.action)  # type: ignore[attr-defined]
                except Exception as exc:
                    # A gate refusal means the policy proposed something the gate forbids —
                    # a wiring bug worth seeing, but not worth aborting the investigation.
                    record["gate"] = {"error": f"{type(exc).__name__}: {exc}"}
        records.append(record)
    return records


def _audit(path: str | Path | None, inv: Investigation) -> None:
    """Append one JSON line per investigation. The original's audit habit, kept."""
    if path is None:
        return
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    record: dict[str, Any] = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "question": inv.question,
        "query": inv.query,
        "query_error": inv.query_error,
        "rows": inv.result.row_count if inv.result else 0,
        "findings": [f.title for f in inv.findings],
        "decisions": [
            {
                "allowed": d["allowed"],
                "reason": d["reason"],
                "action": d["action"],
                "executed": (d.get("gate") or {}).get("executed"),
            }
            for d in inv.decisions
        ],
        "prompt_tokens": inv.prompt_tokens,
        "completion_tokens": inv.completion_tokens,
        "seconds": round(inv.seconds, 3),
        "error": inv.error,
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record) + "\n")
