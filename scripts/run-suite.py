#!/usr/bin/env python3
"""Slice 4: the whole lab as one on-demand suite.

    py -3.12 scripts/run-suite.py                 # everything
    py -3.12 scripts/run-suite.py --skip-model    # fast path, no model needed

Two tiers, deliberately separated:

  * **Tier 1 — deterministic.** Unit tests, replay determinism, guardrails, response policy,
    containment mechanics. No model involved, so a failure is a bug. These must always pass.
  * **Tier 2 — model-dependent.** The eval numbers. A local model's judgement is not
    deterministic, so these report the measured values and fail only below a floor that means
    "the agent stopped working", not "the agent had an off day".

Conflating the two is how test suites become ignored: a flaky assertion about model quality
teaches people to ignore red.
"""

from __future__ import annotations

import argparse
import io
import json
import socket
import sys
import tempfile
import time
import unittest
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from soclab.agent.executor import ElasticExecutor  # noqa: E402
from soclab.agent.guardrails import Action, ActionGate, validate_query  # noqa: E402
from soclab.agent.loop import investigate  # noqa: E402
from soclab.agent.model import ChatModel  # noqa: E402
from soclab.containment import EndpointAgent, endpoint_handler  # noqa: E402
from soclab.eval.metrics import false_positives, query_validity, recall  # noqa: E402
from soclab.labels import LabelSet  # noqa: E402
from soclab.replay import replay  # noqa: E402
from soclab.response import Asset, AssetInventory, ContainmentPolicy  # noqa: E402
from soclab.sinks.dryrun import DryRunSink  # noqa: E402
from soclab.sources.synthetic import SyntheticSource  # noqa: E402

CREDS = Path("data/vm/elastic-credentials.txt")
CA = Path("data/vm/http_ca.crt")
LABELS = Path("data/labels-2026-10-22.json")

QUESTIONS = [
    "Which source IP sent the most failed login attempts?",
    "Is anyone trying to write to SSH authorized_keys?",
    "Which file hashes are downloaded most often?",
]


@dataclass
class Result:
    name: str
    tier: int
    ok: bool
    detail: str = ""
    seconds: float = 0.0


@dataclass
class Suite:
    siem_url: str = ""
    target_url: str = ""
    target_host: str = ""
    token: str = ""
    model_url: str = "http://127.0.0.1:8088/v1"
    model: str = "gemma"
    asset: str = "lab-target"
    sensor: str = "cowrie"
    results: list[Result] = field(default_factory=list)

    # ---- helpers -------------------------------------------------------

    def record(self, name: str, tier: int, fn) -> None:
        print(f"  {name:<34}", end="", flush=True)
        started = time.perf_counter()
        try:
            ok, detail = fn()
        except Exception as exc:  # a stage must not take the suite down
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        elapsed = time.perf_counter() - started
        self.results.append(Result(name, tier, ok, detail, elapsed))
        mark = "PASS" if ok else "FAIL"
        print(f"{mark:<5} {detail[:80]}  ({elapsed:.1f}s)")

    def executor(self) -> ElasticExecutor:
        creds = read_creds(CREDS)
        return ElasticExecutor(
            self.siem_url or creds["url"],
            username=creds.get("user", "elastic"),
            password=creds["password"],
            ca_cert=str(CA) if CA.exists() else None,
            verify_hostname=False,
        )

    # ---- tier 1 --------------------------------------------------------

    def stage_unit_tests(self) -> tuple[bool, str]:
        loader = unittest.TestLoader()
        suite = loader.discover("tests")
        stream = io.StringIO()
        result = unittest.TextTestRunner(stream=stream, verbosity=0).run(suite)
        total = result.testsRun
        bad = len(result.failures) + len(result.errors)
        return bad == 0, f"{total} tests, {bad} failed"

    def stage_determinism(self) -> tuple[bool, str]:
        """Same input twice must produce byte-identical output."""
        source = SyntheticSource(seed=4242, days=0.25)
        with tempfile.TemporaryDirectory() as tmp:
            first = Path(tmp) / "a.ndjson"
            second = Path(tmp) / "b.ndjson"
            for path in (first, second):
                replay(SyntheticSource(seed=4242, days=0.25), DryRunSink(path), batch_size=250)
            a = first.read_bytes()
            b = second.read_bytes()
        if a != b:
            return False, "two replays of the same seed differ"
        return True, f"{a.count(10):,} lines, byte-identical"

    def stage_replay_fidelity(self) -> tuple[bool, str]:
        """Every event the source yields must reach the sink."""
        source = SyntheticSource(seed=99, days=0.1)
        expected = sum(1 for _ in source.iter_events())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.ndjson"
            stats = replay(SyntheticSource(seed=99, days=0.1), DryRunSink(path), batch_size=100)
            written = sum(1 for _ in path.open(encoding="utf-8"))
        ok = stats.events == expected == written
        return ok, f"source={expected} replayed={stats.events} written={written}"

    def stage_guardrails(self) -> tuple[bool, str]:
        accept = [
            "FROM cowrie | STATS n = COUNT(*) BY source.ip | SORT n DESC | LIMIT 5",
            'FROM cowrie | WHERE event.action == "cowrie.login.failed" | LIMIT 10',
            "FROM cowrie | EVAL h = date_trunc(1 hour, @timestamp) | STATS n = COUNT() BY h",
        ]
        reject = [
            ("FROM cowrie | STATS count() BY source.ip", "alias"),
            ("FROM cowrie WHERE x == 1", "pipe"),
            ("FROM windows-logs | LIMIT 1", "index"),
            ("FROM cowrie | SUMMARIZE count() BY x", "Kusto"),
            ("FROM cowrie | WHERE device.name == \"x\"", "unknown field"),
            ('FROM cowrie | WHERE process.command_line LIKE "%busybox%" | LIMIT 5', "RLIKE"),
        ]
        for query in accept:
            check = validate_query(query)
            if not check.ok:
                return False, f"rejected a valid query: {check.reason[:70]}"
        for query, needle in reject:
            check = validate_query(query)
            if check.ok:
                return False, f"accepted an invalid query: {query[:50]}"
            if needle.lower() not in (check.reason or "").lower():
                return False, f"rejection reason lacks {needle!r}: {check.reason[:60]}"
        return True, f"{len(accept)} accepted, {len(reject)} rejected for the right reason"

    def stage_siem(self) -> tuple[bool, str]:
        result = self.executor().run("FROM cowrie | STATS n = COUNT(*)")
        if not result.ok:
            return False, result.error[:100]
        docs = result.rows[0][0]
        return docs > 1000, f"cowrie has {docs:,} documents"

    def stage_target(self) -> tuple[bool, str]:
        if not self.target_url:
            return False, "no --target-url given"
        state = EndpointAgent(self.target_url, self.token).health()
        return True, f"host={state.host} isolated={state.isolated}"

    def stage_containment(self) -> tuple[bool, str]:
        """Dry run inert, armed contains, release restores — checked by probing."""
        if not self.target_url:
            return False, "no --target-url given"
        agent = EndpointAgent(self.target_url, self.token)
        inventory = AssetInventory.from_assets(
            [Asset(name=self.asset, sensor=self.sensor, address=self.target_host)]
        )
        handler = endpoint_handler({self.asset: agent})

        def probe() -> str:
            try:
                with socket.create_connection((self.target_host, 22), timeout=3):
                    return "open"
            except ConnectionRefusedError:
                return "refused"
            except OSError:
                return "filtered"

        before = probe()
        if before != "open":
            return False, f"ssh not open before the test ({before}) — is the target healthy?"

        dry = ActionGate(handler=handler)
        dry.check(Action("isolate_host", self.asset, "suite dry run"))
        if probe() != "open":
            return False, "dry run changed the endpoint"

        armed = ActionGate(
            armed=True, allowed_targets=inventory.names(), handler=handler
        )
        record = armed.check(Action("isolate_host", self.asset, "suite test"))
        if not record["executed"]:
            return False, f"armed action did not execute: {record.get('result')}"
        time.sleep(3)
        during = probe()
        if during != "filtered":
            armed.check(Action("release_host", self.asset, "cleanup"))
            return False, f"expected 'filtered' after isolation, got {during!r}"

        armed.check(Action("release_host", self.asset, "suite cleanup"))
        time.sleep(2)
        after = probe()
        return after == "open", f"open -> {during} -> {after}"

    # ---- tier 2 --------------------------------------------------------

    def stage_agent_eval(self) -> tuple[bool, str]:
        if not LABELS.exists():
            return False, f"{LABELS} missing — run scripts/build-labels.py"
        labels = LabelSet.load(LABELS)
        executor = self.executor()
        model = ChatModel(base_url=self.model_url, model=self.model)
        inventory = AssetInventory.from_assets(
            [Asset(name=self.asset, sensor=self.sensor, address=self.target_host)]
        )
        policy = ContainmentPolicy(inventory=inventory)

        findings, attempts = [], []
        for question in QUESTIONS:
            inv = investigate(question, model, executor, policy=policy)
            findings.extend(inv.findings)
            attempts.extend(inv.attempts)

        recall_result = recall(labels.campaigns, findings)
        fp_result = false_positives(findings, labels)
        qv = query_validity(attempts)
        detail = (
            f"recall={recall_result.rate:.0%} fp/24h={fp_result.per_24h:.1f} "
            f"validity={qv.rate:.0%} findings={len(findings)}"
        )
        # Floors that mean "still working", not "performed well".
        ok = recall_result.rate >= 0.33 and qv.rate >= 0.5 and fp_result.per_24h <= 10
        return ok, detail

    # ---- run -----------------------------------------------------------

    def run(self, skip_model: bool) -> int:
        print("\nTIER 1 — deterministic (a failure here is a bug)\n")
        self.record("unit tests", 1, self.stage_unit_tests)
        self.record("replay determinism", 1, self.stage_determinism)
        self.record("replay fidelity", 1, self.stage_replay_fidelity)
        self.record("query guardrails", 1, self.stage_guardrails)
        self.record("siem reachable and populated", 1, self.stage_siem)
        self.record("target agent reachable", 1, self.stage_target)
        self.record("containment mechanics", 1, self.stage_containment)

        if not skip_model:
            print("\nTIER 2 — model-dependent (reports numbers; fails only on breakage)\n")
            self.record("agent eval", 2, self.stage_agent_eval)

        self.summary()
        return 0 if all(r.ok for r in self.results) else 1

    def summary(self) -> None:
        tier1 = [r for r in self.results if r.tier == 1]
        tier2 = [r for r in self.results if r.tier == 2]
        total = sum(r.seconds for r in self.results)
        print("\n" + "=" * 78)
        print(f"Tier 1: {sum(r.ok for r in tier1)}/{len(tier1)} passed")
        if tier2:
            print(f"Tier 2: {sum(r.ok for r in tier2)}/{len(tier2)} passed")
        print(f"Total:  {sum(r.ok for r in self.results)}/{len(self.results)} in {total:.0f}s")

        failed = [r for r in self.results if not r.ok]
        if failed:
            print("\nFAILURES")
            for r in failed:
                print(f"  [tier {r.tier}] {r.name}: {r.detail}")

        out = Path("docs/suite-result.md")
        lines = ["# Suite result", "", f"Run {time.strftime('%Y-%m-%d %H:%M:%S')}", ""]
        lines.append("| Stage | Tier | Result | Detail | Seconds |")
        lines.append("|---|---|---|---|---|")
        for r in self.results:
            lines.append(
                f"| {r.name} | {r.tier} | {'PASS' if r.ok else 'FAIL'} | "
                f"{r.detail.replace('|', '/')} | {r.seconds:.1f} |"
            )
        out.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"\nwritten to {out}")


def read_creds(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if ":" in line and not line.startswith(" ") and "lab VM" not in line:
            key, _, value = line.partition(":")
            out[key.strip()] = value.strip()
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--siem-url")
    parser.add_argument("--target-url", default="")
    parser.add_argument("--target-host", default="192.168.7.129")
    parser.add_argument("--token-file", default="data/vm/agent-token.txt")
    parser.add_argument("--model-url", default="http://127.0.0.1:8088/v1")
    parser.add_argument("--model", default="gemma")
    parser.add_argument("--skip-model", action="store_true")
    args = parser.parse_args()

    token = ""
    if Path(args.token_file).exists():
        token = Path(args.token_file).read_text(encoding="utf-8").strip()

    suite = Suite(
        siem_url=args.siem_url,
        target_url=args.target_url,
        target_host=args.target_host,
        token=token,
        model_url=args.model_url,
        model=args.model,
    )
    return suite.run(skip_model=args.skip_model)


if __name__ == "__main__":
    sys.exit(main())
